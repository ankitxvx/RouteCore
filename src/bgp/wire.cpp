#include "bgp/wire.hpp"
#include <arpa/inet.h>
#include <bit>
#include <charconv>
#include <cstring>
#include <sstream>

namespace rc {
void put(Bytes &b, uint32_t n, int width) {
    while (width--)
        b.push_back(n >> (8 * width));
}
void append(Bytes &b, View v) { b.insert(b.end(), v.begin(), v.end()); }
struct Reader {
    View s;
    View take(size_t n) {
        if (n > s.size())
            throw Error(3, 1);
        auto v = s.first(n);
        s = s.subspan(n);
        return v;
    }
    uint32_t get(int n = 1) {
        uint32_t x = 0;
        for (auto a : take(n))
            x = (x << 8) | a;
        return x;
    }
    bool more() const { return !s.empty(); }
};
Id Prefix::id() const { return Reader{data}.get(4); }
Prefix Prefix::ipv4(Id n, unsigned len) {
    if (len > 32)
        throw std::invalid_argument("bad mask");
    Prefix p;
    p.bits = len;
    for (int i = 3; i >= 0; --i) {
        p.data[i] = n;
        n >>= 8;
    }
    p.normalize();
    return p;
}
void Prefix::normalize() {
    unsigned off = bits / 8;
    if (bits % 8)
        data[off++] &= 0xff << (8 - bits % 8);
    std::fill(data.begin() + off, data.end(), 0);
}
Prefix Prefix::parse(const std::string &s) {
    Prefix p;
    if (s.starts_with("evpn:")) {
        auto pos = s.find(':', 5);
        unsigned n = 0;
        auto [ptr, err] = std::from_chars(s.data() + 5, s.data() + s.size(), n);
        if (err != std::errc{} || pos == s.npos || ptr != s.data() + pos || !n || n > 255 ||
            s.size() - pos < 3 || s.size() - pos > 511 || (s.size() - pos) % 2 == 0)
            throw std::invalid_argument(s);
        p.family = EVPN;
        p.bits = n;
        for (++pos; pos < s.size(); pos += 2) {
            auto [end, e] = std::from_chars(s.data() + pos, s.data() + pos + 2, n, 16);
            if (e != std::errc{} || end != s.data() + pos + 2)
                throw std::invalid_argument(s);
            p.evpn += char(n);
        }
        return p;
    }
    auto slash = s.find('/');
    p.family = s.find(':') == s.npos ? V4 : V6;
    unsigned limit = p.family == V4 ? 32 : 128, len = limit;
    if (slash != s.npos) {
        auto [ptr, e] = std::from_chars(s.data() + slash + 1, s.data() + s.size(), len);
        if (e != std::errc{} || ptr != s.data() + s.size() || len > limit)
            throw std::invalid_argument(s);
    }
    if (inet_pton(p.family == V4 ? AF_INET : AF_INET6, s.substr(0, slash).c_str(), p.data.data()) !=
        1)
        throw std::invalid_argument(s);
    p.bits = len;
    p.normalize();
    return p;
}
std::string Prefix::str(bool mask) const {
    if (family == EVPN) {
        std::string s = "evpn:" + std::to_string(bits) + ":";
        for (unsigned char c : evpn) {
            s += "0123456789abcdef"[c >> 4];
            s += "0123456789abcdef"[c & 15];
        }
        return s;
    }
    char s[INET6_ADDRSTRLEN];
    inet_ntop(family == V4 ? AF_INET : AF_INET6, data.data(), s, sizeof s);
    return mask ? std::string(s) + "/" + std::to_string(bits) : std::string(s);
}
bool Prefix::contains(const Prefix &p) const {
    if (family == EVPN)
        return *this == p;
    if (family != p.family || p.bits < bits)
        return false;
    int n = bits / 8;
    return !memcmp(data.data(), p.data.data(), n) &&
           (!(bits % 8) || !((data[n] ^ p.data[n]) >> (8 - bits % 8)));
}
size_t Hash::operator()(const Prefix &p) const {
    size_t h = p.bits * 257 + p.family;
    if (p.family == EVPN)
        return h ^ std::hash<std::string>{}(p.evpn);
    for (int i = 0; i < (p.family == V4 ? 4 : 16); ++i)
        h = (h ^ p.data[i]) * 1099511628211ULL;
    return h;
}
bool Path::has(Id n) const {
    for (auto &s : as)
        if (std::ranges::find(s.values, n) != s.values.end())
            return true;
    return false;
}
unsigned Path::length() const {
    unsigned n = 0;
    for (auto &s : as)
        n += s.set ? 1 : s.values.size();
    return n;
}
Id Path::neighbor() const { return as.empty() || as.front().set ? 0 : as.front().values.front(); }
void Path::prepend(Id n) {
    if (as.empty() || as.front().set || as.front().values.size() == 255)
        as.insert(as.begin(), Segment{});
    auto &v = as.front().values;
    v.insert(v.begin(), n);
}
Bytes frame(Message t, View body) {
    if (body.size() > 4077)
        throw Error(6, 0);
    Bytes b(16, 255);
    put(b, 19 + body.size());
    b.push_back(t);
    append(b, body);
    return b;
}
size_t frameLength(View v) {
    if (v.size() < 19)
        return 0;
    if (!std::all_of(v.begin(), v.begin() + 16, [](auto b) { return b == 255; }))
        throw Error(1, 1);
    unsigned n = v[16] * 256 + v[17], t = v[18];
    if (t < 1 || t > 5)
        throw Error(1, 3, {v[18]});
    constexpr unsigned min[]{0, 29, 23, 21, 19, 23};
    if (n < min[t] || n > 4096 || ((t == 4 || t == 5) && n != min[t]))
        throw Error(1, 2, {v[16], v[17]});
    return n;
}
static Bytes afi(Family f, bool pad = false) {
    Bytes b;
    put(b, f == EVPN ? 25 : unsigned(f));
    if (pad)
        b.push_back(0);
    b.push_back(f == EVPN ? 70 : 1);
    return b;
}
static Family family(Reader &r, bool pad = false) {
    auto n = r.get(2);
    if (pad)
        r.get();
    auto s = r.get();
    if (n == 25 && s == 70)
        return EVPN;
    return s == 1 && (n == 1 || n == 2) ? Family(n) : Family(0);
}
Bytes refresh(Family f) { return frame(Refresh, afi(f, true)); }
Family readRefresh(View body) {
    Reader r{body};
    return family(r, true);
}
Bytes makeOpen(Id asn, Id router, uint16_t hold, unsigned mp, bool helper) {
    Bytes b{4};
    put(b, asn > 65535 ? 23456 : asn);
    put(b, hold);
    put(b, router, 4);
    Bytes c{2, 0, 65, 4};
    put(c, asn, 4);
    for (auto f : families)
        if (mp & f) {
            append(c, Bytes{1, 4});
            append(c, afi(f, true));
        }
    if (helper)
        append(c, Bytes{64, 2, 0, 0});
    b.push_back(c.size() + 2);
    b.push_back(2);
    b.push_back(c.size());
    append(b, c);
    return frame(Open, b);
}
Hello readOpen(View body) {
    Hello h;
    Reader r{body};
    try {
        if (r.get() != 4)
            throw Error(2, 1, {0, 4});
        h.asn = r.get(2);
        h.hold = r.get(2);
        h.router = r.get(4);
        if (!h.router || h.router >= 0xe0000000)
            throw Error(2, 3);
        if (h.hold == 1 || h.hold == 2)
            throw Error(2, 6);
        auto n = r.get();
        if (n != r.s.size())
            throw Error(2, 0);
        while (r.more()) {
            if (r.get() != 2)
                throw Error(2, 4);
            Reader caps{r.take(r.get())};
            while (caps.more()) {
                auto t = caps.get();
                Reader v{caps.take(caps.get())};
                if (t == 1 && v.s.size() == 4)
                    h.mp |= family(v, true);
                if (t == 2 && v.s.empty())
                    h.refresh = true;
                if (t == 65 && v.s.size() == 4) {
                    h.asn = v.get(4);
                    h.wide = true;
                }
                if (t == 64 && v.s.size() % 4 == 2) {
                    auto gr = v.get(2);
                    h.restartTime = gr & 4095;
                    h.restart = gr & 32768;
                    while (v.more()) {
                        auto f = family(v);
                        h.gr |= f;
                        if (v.get() & 128)
                            h.forwarding |= f;
                    }
                }
            }
        }
    } catch (const Error &e) {
        if (e.code == 3)
            throw Error(2, 0);
        throw;
    }
    return h;
}
static void attr(Bytes &b, uint8_t flags, uint8_t type, View val) {
    bool ext = val.size() > 255;
    b.push_back(flags | (ext ? 16 : 0));
    b.push_back(type);
    put(b, val.size(), ext ? 2 : 1);
    append(b, val);
}
static void nlri(Bytes &b, const Prefix &p) {
    b.push_back(p.bits);
    if (p.family == EVPN) {
        b.push_back(p.evpn.size());
        b.insert(b.end(), p.evpn.begin(), p.evpn.end());
    } else
        append(b, View(p.data).first((p.bits + 7) / 8));
}
static void prefixes(Reader &r, Family f, std::vector<Prefix> &out) {
    while (r.more()) {
        Prefix p;
        p.family = f;
        p.bits = r.get();
        if (f == EVPN) {
            auto v = r.take(r.get());
            if (v.empty())
                throw Error(3, 10);
            p.evpn.assign(v.begin(), v.end());
        } else {
            if (p.bits > (f == V4 ? 32 : 128))
                throw Error(3, 10);
            auto v = r.take((p.bits + 7) / 8);
            std::copy(v.begin(), v.end(), p.data.begin());
            p.normalize();
        }
        out.push_back(std::move(p));
    }
}
Bytes endOfRib(Family f) {
    Bytes a, b{0, 0};
    if (f != V4)
        attr(a, 128, 15, afi(f));
    put(b, a.size());
    append(b, a);
    return frame(Update, b);
}
Bytes encode(std::span<const Prefix> ps, const Path *p, bool internal, bool wide) {
    if (ps.empty())
        throw std::invalid_argument("empty update");
    auto f = ps[0].family;
    Bytes b, a, n;
    for (auto &x : ps) {
        if (x.family != f)
            throw std::invalid_argument("mixed families");
        nlri(n, x);
    }
    if (f == V4 && !p) {
        put(b, n.size());
        append(b, n);
        put(b, 0);
        return frame(Update, b);
    }
    put(b, 0);
    if (f != V4) {
        Bytes m = afi(f);
        if (p) {
            int len = f == V6 ? 16 : 4;
            m.push_back(len);
            append(m, View(p->hop.data).first(len));
            m.push_back(0);
        }
        append(m, n);
        attr(a, 128, p ? 14 : 15, m);
    }
    if (p) {
        attr(a, 64, 1, Bytes{p->origin});
        auto path = [&](bool full) {
            Bytes v;
            for (auto &s : p->as) {
                v.push_back(s.set ? 1 : 2);
                v.push_back(s.values.size());
                for (auto x : s.values)
                    put(v, !full && x > 65535 ? 23456 : x, full ? 4 : 2);
            }
            return v;
        };
        attr(a, 64, 2, path(wide));
        if (!wide && std::ranges::any_of(p->as, [](auto &s) {
                return std::ranges::any_of(s.values, [](auto x) { return x > 65535; });
            }))
            attr(a, 192, 17, path(true));
        if (f == V4)
            attr(a, 64, 3, View(p->hop.data).first(4));
        auto number = [&](int flags, int type, Id value) {
            Bytes v;
            put(v, value, 4);
            attr(a, flags, type, v);
        };
        if (p->med)
            number(128, 4, *p->med);
        if (internal) {
            number(64, 5, p->pref);
            if (p->originator)
                number(128, 9, p->originator);
            if (!p->clusters.empty()) {
                Bytes v;
                for (auto x : p->clusters)
                    put(v, x, 4);
                attr(a, 128, 10, v);
            }
        }
        append(a, p->transit);
    }
    put(b, a.size());
    append(b, a);
    if (f == V4)
        append(b, n);
    return frame(Update, b);
}

static std::vector<Segment> segments(Reader v, int width) {
    std::vector<Segment> result;
    while (v.more()) {
        auto type = v.get(), n = v.get();
        if (!n || (type != 1 && type != 2))
            throw Error(3, 11);
        Segment s;
        s.set = type == 1;
        while (n--) {
            auto a = v.get(width);
            if (!a)
                throw Error(3, 11);
            s.values.push_back(a);
        }
        result.push_back(std::move(s));
    }
    return result;
}
static bool validHop(const Prefix &p) {
    return p.family == V4
               ? p.data[0] != 0 && p.data[0] < 224
               : p.data[0] != 255 && std::ranges::any_of(p.data, [](auto b) { return b; });
}
Change decode(View body, bool internal, bool wide) {
    Reader r{body};
    Change c;
    Path &p = c.path;
    Reader w{r.take(r.get(2))};
    prefixes(w, V4, c.del);
    Reader a{r.take(r.get(2))};
    prefixes(r, V4, c.add);
    bool v4 = !c.add.empty(), bad = false;
    if (a.s.empty() && !v4 && c.del.empty())
        c.eor = V4;
    bool seen[256]{};
    Path as4;
    auto total = a.s.size();
    while (a.more()) {
        if (a.s.size() < 3) {
            bad = true;
            break;
        }
        auto start = a.s;
        auto flags = a.get(), t = a.get();
        bool mp = t == 14 || t == 15;
        int width = (flags & 16) ? 2 : 1;
        if (a.s.size() < unsigned(width)) {
            if (mp)
                throw Error(3, 1);
            bad = true;
            break;
        }
        auto len = a.get(width);
        if (len > a.s.size()) {
            if (mp)
                throw Error(3, 1);
            bad = true;
            break;
        }
        Reader v{a.take(len)};
        if (seen[t]) {
            if (mp)
                throw Error(3, 1);
            continue;
        }
        seen[t] = true;
        auto kind = flags & 192;
        if (mp) {
            if (kind != 128)
                bad = true;
            auto f = family(v);
            if (!f)
                throw Error(3, 9);
            if (t == 15) {
                if (!v.more() && total == start.size() - a.s.size() && c.add.empty() &&
                    c.del.empty())
                    c.eor = f;
                prefixes(v, f, c.del);
                continue;
            }
            auto bytes = v.take(v.get());
            v.get();
            size_t size = f == V6 ? 16 : 4;
            if (bytes.size() != size && !(f == V6 && bytes.size() == 32))
                bad = true;
            else {
                c.mpHop.family = f == V6 ? V6 : V4;
                c.mpHop.bits = size * 8;
                std::copy_n(bytes.begin(), size, c.mpHop.data.begin());
                if (!validHop(c.mpHop))
                    bad = true;
            }
            prefixes(v, f, c.add);
            continue;
        }
        bool known = t == 1 || t == 2 || t == 3 || t == 5 || t == 6;
        bool optional = t == 4 || t == 9 || t == 10;
        if ((known && kind != 64) || (optional && kind != 128) || ((flags & 32) && kind != 192)) {
            if (t != 6 && t != 7)
                bad = true;
            continue;
        }
        switch (t) {
        case 1:
            if (len != 1 || (p.origin = v.get()) > 2)
                bad = true;
            break;
        case 2:
            try {
                p.as = segments(v, wide ? 4 : 2);
            } catch (const Error &) {
                bad = true;
            }
            break;
        case 3:
            if (len != 4 || !validHop(p.hop = Prefix::ipv4(v.get(4))))
                bad = true;
            break;
        case 4:
            if (len != 4)
                bad = true;
            else
                p.med = v.get(4);
            break;
        case 5:
            if (internal) {
                if (len != 4)
                    bad = true;
                else
                    p.pref = v.get(4);
            }
            break;
        case 9:
            if (internal) {
                if (len != 4)
                    bad = true;
                else
                    p.originator = v.get(4);
            }
            break;
        case 10:
            if (internal) {
                if (len % 4)
                    bad = true;
                else
                    while (v.more())
                        p.clusters.push_back(v.get(4));
            }
            break;
        case 17:
            if (!wide && kind == 192) {
                try {
                    as4.as = segments(v, 4);
                } catch (const Error &) {
                }
            }
            break;
        default:
            if (t == 6 && len)
                break;
            if (t == 7 && (kind != 192 || len != (wide ? 8u : 6u)))
                break;
            if (t == 18 && (wide || len != 8))
                break;
            if ((t == 8 || t == 16 || t == 32) && (kind != 192 || !len ||
                                                   len % (t == 8    ? 4
                                                          : t == 16 ? 8
                                                                    : 12)))
                bad = true;
            if (!known && !(flags & 128))
                bad = true;
            if (flags & 64) {
                auto pos = p.transit.size();
                append(p.transit, start.first(start.size() - a.s.size()));
                if (!known && t != 7 && t != 8 && t != 16 && t != 18 && t != 32)
                    p.transit[pos] |= 32;
            }
        }
    }
    if (!as4.as.empty() && as4.length() <= p.length()) {
        unsigned keep = p.length() - as4.length();
        std::vector<Segment> merged;
        for (auto s : p.as) {
            if (!keep)
                break;
            if (!s.set && s.values.size() > keep)
                s.values.resize(keep);
            keep -= s.set ? 1 : s.values.size();
            merged.push_back(std::move(s));
        }
        merged.insert(merged.end(), as4.as.begin(), as4.as.end());
        p.as = std::move(merged);
    }
    if (!c.add.empty() &&
        (bad || !seen[1] || !seen[2] || (v4 && !seen[3]) || (internal && !seen[5]))) {
        c.del.insert(c.del.end(), c.add.begin(), c.add.end());
        c.add.clear();
        c.treated = true;
    }
    if (!v4 && c.mpHop.bits)
        p.hop = c.mpHop;
    return c;
}
} // namespace rc
