#pragma once
#include "rib/table.hpp"
namespace rc {
class Fib {
    unsigned table;
    int fd = -1, monitor = -1;
    std::vector<std::pair<Prefix, unsigned>> links;
    std::unordered_map<Prefix, std::vector<Prefix>, Hash> installed;
    unsigned interface(const Prefix &) const;
    bool change(const Prefix &, const std::vector<Prefix> &);

  public:
    unsigned errors = 0;
    explicit Fib(unsigned table);
    ~Fib();
    bool pollLinks();
    bool reachable(const Prefix &hop) const { return interface(hop) != 0; }
    void sync(const Prefix &, const Routes &);
    std::string show() const;
};
} // namespace rc
