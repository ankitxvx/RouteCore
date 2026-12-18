#pragma once
#include "bgp/wire.hpp"
#include <functional>
#include <memory>
#include <unordered_map>
#include <unordered_set>

namespace rc {
// Compressed binary radix tree. Index zero is the null link.
class Patricia {
    struct Node {
        Id key = 0;
        unsigned bits = 0;
        int child[2]{};
        bool present = false;
    };
    std::vector<Node> nodes{Node{}};
    int root = 0, freeHead = 0;
    int allocate(Node);
    int change(int, Id, unsigned, bool);

  public:
    void insert(Id key, unsigned bits);
    void erase(Id key, unsigned bits);
    int lookup(Id key) const;
};
struct Route {
    Id peer = 0, router = 0;
    bool internal = false, client = false, stale = false;
    std::shared_ptr<const Path> path;
    bool operator==(const Route &x) const {
        return peer == x.peer && router == x.router && internal == x.internal &&
               client == x.client && stale == x.stale && *path == *x.path;
    }
};
using Routes = std::vector<Route>;
using Keys = std::unordered_set<Prefix, Hash>;
using Reach = std::function<bool(const Prefix &)>;
Routes select(const Routes &, const Reach &, unsigned limit);
class Table {
    struct Entry {
        Routes in, best;
    };
    std::unordered_map<Prefix, Entry, Hash> db;
    std::unordered_map<Id, Keys> index;
    Patricia trie;
    Reach reachable;
    unsigned limit;
    bool recalc(const Prefix &, Entry &);

  public:
    explicit Table(
        unsigned limit = 1, Reach reach = [](auto &) { return true; })
        : reachable(std::move(reach)), limit(limit) {}
    bool put(const Prefix &, const Route &);
    bool erase(const Prefix &, Id);
    bool recompute(const Prefix &p) {
        auto it = db.find(p);
        return it != db.end() && recalc(p, it->second);
    }
    const Routes &paths(const Prefix &, bool all = false) const;
    std::string explain(const Prefix &) const;
    const Keys &from(Id) const;
    template <class F> void each(F fn) const {
        for (auto &[p, e] : db)
            fn(p, e.best);
    }
    size_t size() const { return db.size(); }
    std::optional<Prefix> lookup(Prefix) const;
};
} // namespace rc
