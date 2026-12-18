#pragma once
#include "rib/table.hpp"
namespace rc {
struct Neighbor {
    Id ip = 0, asn = 0, source = 0;
    unsigned port = 179;
    bool passive = false, client = false, self = false;
    unsigned af = V4;
    std::string in, out;
};
struct Rule {
    bool permit = false;
    Prefix prefix;
    std::optional<Id> pref, med;
};
struct Config {
    Id asn = 0, router = 0, cluster = 0, listen = 0;
    unsigned port = 179, hold = 90, retry = 5, table = 0, ecmp = 1;
    Prefix local6;
    std::vector<Neighbor> peers;
    std::unordered_map<Prefix, Path, Hash> networks;
    std::unordered_map<std::string, std::vector<Rule>> maps;
    bool apply(const std::string &, const Prefix &, Path &) const;
    static Config read(const std::string &);
};
std::optional<Path> advertise(const Config &, const Neighbor &, Id local, Id remote, const Prefix &,
                              const Routes &);
} // namespace rc
