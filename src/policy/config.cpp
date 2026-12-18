#include "policy/config.hpp"
#include <charconv>
#include <fstream>
#include <sstream>
namespace rc {
static unsigned number(const std::string &s, unsigned max = UINT32_MAX, unsigned min = 0) {
    unsigned n;
    auto [end, err] = std::from_chars(s.data(), s.data() + s.size(), n);
    if (err != std::errc{} || end != s.data() + s.size() || n > max || n < min)
        throw std::invalid_argument("invalid number " + s);
    return n;
}
static Id ip(const std::string &s, bool any = false) {
    auto p = Prefix::parse(s);
    if (p.family != V4 || p.bits != 32 || (!any && !p.id()) || p.data.front() >= 224)
        throw std::invalid_argument("invalid address " + s);
    return p.id();
}
Config Config::read(const std::string &file) {
    Config c;
    std::ifstream in(file);
    if (!in)
        throw std::runtime_error("cannot open " + file);
    int n = 0;
    std::string line;
    try {
        while (std::getline(in, line)) {
            ++n;
            std::istringstream row(line.substr(0, line.find('#')));
            std::string k, s;
            if (!(row >> k))
                continue;
            auto next = [&]() {
                std::string v;
                if (!(row >> v))
                    throw std::invalid_argument("missing argument");
                return v;
            };
            auto port = [&]() { return number(next(), 65535, 1); };
            if (k == "router") {
                c.asn = number(next(), UINT32_MAX, 1);
                c.router = ip(next());
            } else if (k == "cluster-id")
                c.cluster = ip(next());
            else if (k == "listen") {
                c.listen = ip(next(), true);
                c.port = port();
            } else if (k == "ipv6-next-hop") {
                c.local6 = Prefix::parse(next());
                if (c.local6.family != V6 || c.local6.bits != 128)
                    throw std::invalid_argument(k);
            } else if (k == "hold") {
                c.hold = number(next(), 65535);
                if (c.hold && c.hold < 3)
                    throw std::invalid_argument(k);
            } else if (k == "retry")
                c.retry = number(next(), 3600, 1);
            else if (k == "fib-table")
                c.table = number(next(), 252, 1);
            else if (k == "ecmp")
                c.ecmp = number(next(), 32, 1);
            else if (k == "network") {
                auto p = Prefix::parse(next());
                Path path;
                while (row >> s) {
                    if (s == "med")
                        path.med = number(next());
                    else if (s == "rt" && p.family == EVPN) {
                        auto as = number(next(), 65535);
                        auto val = number(next());
                        path.transit = {192, 16, 8, 0, 2};
                        put(path.transit, as);
                        put(path.transit, val, 4);
                    } else
                        throw std::invalid_argument(s);
                }
                c.networks[p] = path;
            } else if (k == "map") {
                auto name = next();
                auto mode = next();
                Rule r;
                if (mode != "permit" && mode != "deny")
                    throw std::invalid_argument(mode);
                r.permit = mode == "permit";
                r.prefix = Prefix::parse(next());
                while (row >> s) {
                    if (s == "pref")
                        r.pref = number(next());
                    else if (s == "med")
                        r.med = number(next());
                    else
                        throw std::invalid_argument(s);
                }
                c.maps[name].push_back(r);
            } else if (k == "peer") {
                Neighbor p;
                p.ip = ip(next());
                p.asn = number(next(), UINT32_MAX, 1);
                while (row >> s) {
                    if (s == "port")
                        p.port = port();
                    else if (s == "source")
                        p.source = ip(next());
                    else if (s == "passive")
                        p.passive = true;
                    else if (s == "client")
                        p.client = true;
                    else if (s == "next-hop-self")
                        p.self = true;
                    else if (s == "ipv6")
                        p.af |= V6;
                    else if (s == "evpn")
                        p.af |= EVPN;
                    else if (s == "in")
                        p.in = next();
                    else if (s == "out")
                        p.out = next();
                    else
                        throw std::invalid_argument(s);
                }
                if (std::ranges::find(c.peers, p.ip, &Neighbor::ip) != c.peers.end())
                    throw std::invalid_argument("duplicate peer");
                c.peers.push_back(p);
            } else
                throw std::invalid_argument(k);
            if (row >> s)
                throw std::invalid_argument("unexpected " + s);
        }
        if (!c.asn)
            throw std::invalid_argument("missing router");
        if (!c.cluster)
            c.cluster = c.router;
        for (auto &p : c.peers) {
            if (p.client && p.asn != c.asn)
                throw std::invalid_argument("external reflector client");
            if ((p.af & V6) && !c.local6.bits)
                throw std::invalid_argument("missing ipv6-next-hop");
            for (auto &map : {p.in, p.out})
                if (!map.empty() && !c.maps.contains(map))
                    throw std::invalid_argument("unknown map " + map);
        }
    } catch (const std::exception &e) {
        throw std::runtime_error(file + " line " + std::to_string(n) + ": " + e.what());
    }
    return c;
}
bool Config::apply(const std::string &name, const Prefix &p, Path &path) const {
    if (name.empty())
        return true;
    for (auto &r : maps.at(name))
        if (r.prefix.contains(p)) {
            if (r.pref)
                path.pref = *r.pref;
            if (r.med)
                path.med = *r.med;
            return r.permit;
        }
    return false;
}
std::optional<Path> advertise(const Config &c, const Neighbor &to, Id local, Id remote,
                              const Prefix &key, const Routes &best) {
    if (best.empty() || !(key.family & to.af))
        return {};
    auto &r = best.front();
    Path p = *r.path;
    if (r.peer == to.ip || (p.originator && p.originator == remote))
        return {};
    bool internal = c.asn == to.asn;
    if (!internal) {
        if (p.has(to.asn))
            return {};
        p.prepend(c.asn);
        if (r.peer)
            p.med.reset();
        p.originator = 0;
        p.clusters.clear();
    } else if (r.peer && r.internal) {
        if (!r.client && !to.client)
            return {};
        if (!p.originator)
            p.originator = r.router;
        p.clusters.insert(p.clusters.begin(), c.cluster);
    }
    if (!internal || !r.peer || to.self)
        p.hop = key.family == V6 ? c.local6 : Prefix::ipv4(local);
    if (!c.apply(to.out, key, p))
        return {};
    return p;
}
} // namespace rc
