#include "policy/config.hpp"
#include <gtest/gtest.h>
#include <random>
using namespace rc;
static Path sample() {
    Path p;
    p.hop = Prefix::parse("192.0.2.1");
    p.med = 7;
    p.prepend(65001);
    return p;
}
static View body(const Bytes &b) { return View(b).subspan(19); }
class Mask : public testing::TestWithParam<unsigned> {};
TEST_P(Mask, CanonicalIPv4) {
    auto p = Prefix::ipv4(0xc0a801ff, GetParam());
    EXPECT_EQ(Prefix::parse("192.168.1.255/" + std::to_string(GetParam())), p);
    EXPECT_TRUE(p.contains(Prefix::ipv4(0xc0a801ff)));
    EXPECT_EQ(Prefix::parse(p.str()), p);
    if (GetParam()) {
        EXPECT_FALSE(p.contains(Prefix::ipv4(p.id() ^ (1u << (32 - GetParam())))));
    }
}
TEST_P(Mask, RadixFallback) {
    Patricia t;
    auto n = GetParam();
    Id x = 0xdeadbeef;
    if (n)
        t.insert(x, n - 1);
    t.insert(x, n);
    t.insert(~x, 32);
    EXPECT_EQ(t.lookup(x), int(n));
    t.erase(x, n);
    EXPECT_EQ(t.lookup(x), int(n) - 1);
    EXPECT_EQ(t.lookup(~x), 32);
    t.insert(x, n);
    EXPECT_EQ(t.lookup(x), int(n));
}
TEST_P(Mask, UpdateAndWithdraw) {
    auto p = sample();
    std::vector<Prefix> nets{Prefix::ipv4(0x83ac8a17, GetParam())};
    auto m = encode(nets, &p, false, false);
    EXPECT_EQ(frameLength(m), m.size());
    auto u = decode(body(m), false, false);
    EXPECT_EQ(u.path, p);
    EXPECT_EQ(u.add, nets);
    auto w = encode(nets, nullptr, false, false);
    EXPECT_EQ(decode(body(w), false, false).del, nets);
}
INSTANTIATE_TEST_SUITE_P(IPv4, Mask, testing::Range(0u, 33u));
TEST(Trie, RandomDifferential) {
    Patricia t;
    std::mt19937 rng(8);
    Keys model;
    for (int i = 0; i < 5000; ++i) {
        auto key = Prefix::ipv4(rng(), rng() % 33);
        if (i % 3 == 0 && !model.empty()) {
            key = *model.begin();
            t.erase(key.id(), key.bits);
            model.erase(key);
        } else {
            model.insert(key);
            t.insert(key.id(), key.bits);
        }
        Id x = rng();
        int expected = 32;
        while (expected >= 0 && !model.contains(Prefix::ipv4(x, expected)))
            --expected;
        ASSERT_EQ(t.lookup(x), expected);
    }
}
TEST(Wire, OpenCapabilities) {
    auto b = makeOpen(4200000000u, 123, 3, V4 | V6, true);
    auto h = readOpen(body(b));
    EXPECT_EQ(h.asn, 4200000000u);
    EXPECT_EQ(h.mp, 3u);
    EXPECT_TRUE(h.wide && h.refresh);
    EXPECT_THROW(readOpen(body(makeOpen(12, 1, 2, V4, false))), Error);
}
TEST(Wire, Framing) {
    auto b = frame(Keepalive);
    for (size_t n = 0; n < 19; ++n)
        EXPECT_EQ(frameLength(View(b).first(n)), 0u);
    EXPECT_EQ(frameLength(b), 19u);
    b[0] = 1;
    EXPECT_THROW(frameLength(b), Error);
    b[0] = 255;
    b[17] = 20;
    EXPECT_THROW(frameLength(b), Error);
    b[17] = 19;
    b[18] = 6;
    EXPECT_THROW(frameLength(b), Error);
}
TEST(Wire, RecoverBadOrigin) {
    auto p = sample();
    std::vector<Prefix> nets{Prefix::parse("10.0.0.0/8")};
    auto b = encode(nets, &p, false, true);
    b.at(26) = 3;
    auto u = decode(body(b), false, true);
    EXPECT_TRUE(u.treated);
    EXPECT_TRUE(u.add.empty());
    EXPECT_EQ(u.del, nets);
    b.pop_back();
    EXPECT_THROW(decode(body(b), false, true), Error);
}
TEST(Wire, LargeAsn) {
    auto p = sample();
    p.prepend(4200000012u);
    p.pref = 200;
    std::vector<Prefix> nets{Prefix::ipv4(0, 0)};
    for (bool wide : {false, true})
        EXPECT_EQ(decode(body(encode(nets, &p, true, wide)), true, wide).path, p);
}
TEST(Wire, Multiprotocol) {
    for (auto f : families) {
        EXPECT_EQ(readRefresh(body(refresh(f))), f);
        EXPECT_EQ(decode(body(endOfRib(f)), true, true).eor, unsigned(f));
    }
    for (auto &s : {"2001:db8:12::/48", "evpn:3:0000fde8000000010000000020c0000201"}) {
        auto p = sample();
        std::vector<Prefix> nets{Prefix::parse(s)};
        if (nets[0].family == V6)
            p.hop = Prefix::parse("2001:db8::1");
        auto u = decode(body(encode(nets, &p, true, true)), true, true);
        EXPECT_EQ(u.add, nets);
        EXPECT_EQ(u.path, p);
        EXPECT_EQ(decode(body(encode(nets, nullptr, true, true)), true, true).del, nets);
    }
}
static Route route(Id id, Path path, bool internal = false) {
    path.hop = Prefix::ipv4(id);
    return {id, id, internal, false, false, std::make_shared<Path>(path)};
}
TEST(Rib, RankingAndReachability) {
    auto p = sample(), q = p;
    auto k = Prefix::parse("10.0.0.0/8");
    bool up = true;
    Table t(1, [&](auto &h) { return up || h.id() != 2; });
    EXPECT_TRUE(t.put(k, route(1, p)));
    EXPECT_FALSE(t.put(k, route(1, p)));
    q.pref = 200;
    t.put(k, route(2, q));
    EXPECT_EQ(t.paths(k).front().peer, 2u);
    up = false;
    EXPECT_TRUE(t.recompute(k));
    EXPECT_EQ(t.paths(k).front().peer, 1u);
    EXPECT_EQ(t.paths(k, true).size(), 2u);
    EXPECT_TRUE(t.erase(k, 1));
    EXPECT_FALSE(t.lookup(k));
    EXPECT_FALSE(t.erase(k, 1));
    t.erase(k, 2);
    EXPECT_EQ(t.size(), 0u);
}
TEST(Rib, DecisionOrder) {
    auto p = sample(), q = p;
    auto winner = [&] {
        return rc::select(
                   {route(1, p, true), route(2, q)}, [](auto &) { return true; }, 1)
            .front()
            .peer;
    };
    EXPECT_EQ(winner(), 2u);
    q.med = 9;
    EXPECT_EQ(winner(), 1u);
    p.origin = 1;
    EXPECT_EQ(winner(), 2u);
    q.prepend(65002);
    EXPECT_EQ(winner(), 1u);
    q.pref = 101;
    EXPECT_EQ(winner(), 2u);
}
TEST(Rib, Ecmp) {
    Table t(2);
    auto k = Prefix::ipv4(0, 0);
    auto p = sample();
    for (auto id : {3, 1, 2})
        t.put(k, route(id, p));
    EXPECT_EQ(t.paths(k).size(), 2u);
    EXPECT_EQ(t.paths(k).front().peer, 1u);
    t.erase(k, 1);
    EXPECT_EQ(t.paths(k).front().peer, 2u);
}
TEST(Explain, ReportsUnreachableAndMissingRoutes) {
    Table t(1, [](const auto &) { return false; });
    auto k = Prefix::parse("10.0.0.0/8");
    EXPECT_EQ(t.explain(k), "No candidates for 10.0.0.0/8\n");
    t.put(k, route(1, sample()));
    EXPECT_NE(t.explain(k).find("selected 0"), std::string::npos);
    EXPECT_NE(t.explain(k).find("unreachable next hop"), std::string::npos);
    EXPECT_TRUE(t.paths(k).empty());
}
TEST(Explain, UsesFinalWinnerForEarlyEliminations) {
    Table t;
    auto k = Prefix::ipv4(0, 0);
    auto p = sample();
    p.origin = 1;
    t.put(k, route(1, p));
    p.origin = 0;
    t.put(k, route(2, p));
    EXPECT_NE(t.explain(k).find("higher ORIGIN (1 vs 0)"), std::string::npos);
    p.pref = 200;
    t.put(k, route(3, p));
    auto text = t.explain(k);
    EXPECT_NE(text.find("lower LOCAL_PREF (100 vs 200)"), std::string::npos);
    EXPECT_EQ(text.find("higher ORIGIN"), std::string::npos);
    t.put(k, route(0, sample()));
    EXPECT_NE(t.explain(k).find("locally originated route preferred"), std::string::npos);
}
TEST(Explain, ComparesMedWithinNeighboringAs) {
    Table t;
    auto k = Prefix::ipv4(0, 0);
    auto p = sample();
    t.put(k, route(2, p, true));
    p.med = 12;
    t.put(k, route(3, p));
    p.as.clear();
    p.prepend(65002);
    p.med = 30;
    t.put(k, route(1, p));
    auto text = t.explain(k);
    EXPECT_NE(text.find("higher MED within AS 65001 (12 vs 7)"), std::string::npos);
    EXPECT_NE(text.find("eBGP preferred over iBGP"), std::string::npos);
    EXPECT_NE(text.find("Primary  0.0.0.1"), std::string::npos);
}
TEST(Explain, DistinguishesEcmpAndTieBreakers) {
    Table t(2);
    auto k = Prefix::ipv4(0, 0);
    for (auto id : {3, 1, 2})
        t.put(k, route(id, sample()));
    auto duplicate = route(1, sample());
    duplicate.peer = 4;
    t.put(k, duplicate);
    auto text = t.explain(k);
    EXPECT_NE(text.find("ECMP     0.0.0.2"), std::string::npos);
    EXPECT_NE(text.find("higher router/originator ID"), std::string::npos);
    EXPECT_NE(text.find("ECMP limit reached"), std::string::npos);
    EXPECT_NE(text.find("higher peer address, duplicate next hop"), std::string::npos);
    EXPECT_EQ(t.paths(k).size(), 2u);
}
TEST(Policy, ReflectionAndLoops) {
    Config c;
    c.asn = 65000;
    c.cluster = 7;
    Neighbor to;
    to.ip = 9;
    to.asn = c.asn;
    auto k = Prefix::ipv4(0, 0);
    auto r = route(2, sample(), true);
    EXPECT_FALSE(advertise(c, to, 1, 9, k, {r}));
    to.client = true;
    auto path = advertise(c, to, 1, 9, k, {r});
    ASSERT_TRUE(path);
    EXPECT_EQ(path->originator, 2u);
    EXPECT_EQ(path->clusters.front(), 7u);
    to.asn = 65001;
    EXPECT_FALSE(advertise(c, to, 1, 9, k, {r}));
}
TEST(Policy, FirstMatch) {
    Config c;
    c.maps["in"] = {{false, Prefix::parse("10.0.0.0/8"), {}, {}},
                    {true, Prefix::ipv4(0, 0), 250, {}}};
    Path p;
    EXPECT_FALSE(c.apply("in", Prefix::parse("10.1.0.0/16"), p));
    EXPECT_TRUE(c.apply("in", Prefix::parse("11.0.0.0/8"), p));
    EXPECT_EQ(p.pref, 250u);
}
