#include "rib/table.hpp"
#include <bit>
#include <tuple>
namespace rc {
static Id mask(unsigned bits) { return bits ? UINT32_MAX << (32 - bits) : 0; }
static unsigned branch(Id k, unsigned n) { return (k >> (31 - n)) & 1; }
int Patricia::allocate(Node n) {
    if (!freeHead) {
        nodes.push_back(n);
        return int(nodes.size() - 1);
    }
    int i = freeHead;
    freeHead = nodes[i].child[0];
    nodes[i] = n;
    return i;
}
int Patricia::change(int i, Id k, unsigned len, bool add) {
    if (!i)
        return add ? allocate({k, len, {}, true}) : 0;
    auto node = nodes[i];
    unsigned common = std::min({len, node.bits, unsigned(std::countl_zero(k ^ node.key))});
    if (common < node.bits) {
        if (!add)
            return i;
        Node parent{k & mask(common), common, {}, len == common};
        parent.child[branch(node.key, common)] = i;
        if (len != common)
            parent.child[branch(k, common)] = allocate({k, len, {}, true});
        return allocate(parent);
    }
    if (len == common)
        node.present = add;
    else {
        unsigned b = branch(k, common);
        node.child[b] = change(node.child[b], k, len, add);
    }
    if (!node.present && (!node.child[0] || !node.child[1])) {
        nodes[i].child[0] = freeHead;
        freeHead = i;
        return node.child[0] | node.child[1];
    }
    nodes[i] = node;
    return i;
}
void Patricia::insert(Id k, unsigned n) {
    if (n > 32)
        throw std::invalid_argument("mask");
    root = change(root, k & mask(n), n, true);
}
void Patricia::erase(Id k, unsigned n) {
    if (n > 32)
        throw std::invalid_argument("mask");
    root = change(root, k & mask(n), n, false);
}
int Patricia::lookup(Id k) const {
    int best = -1;
    for (int i = root; i;) {
        auto &n = nodes[i];
        if ((k & mask(n.bits)) != n.key)
            break;
        if (n.present)
            best = n.bits;
        if (n.bits == 32)
            break;
        i = n.child[branch(k, n.bits)];
    }
    return best;
}
Routes select(const Routes &routes, const Reach &reachable, unsigned limit) {
    Routes finalists;
    auto rank = [](const Route &r) {
        auto &p = *r.path;
        return std::tuple{r.peer != 0, ~p.pref, p.length(), p.origin};
    };
    for (auto &r : routes) {
        if (r.peer && !reachable(r.path->hop))
            continue;
        if (!finalists.empty() && rank(r) > rank(finalists.front()))
            continue;
        if (!finalists.empty() && rank(r) < rank(finalists.front()))
            finalists.clear();
        finalists.push_back(r);
    }
    if (finalists.size() < 2)
        return finalists;
    // Reduce MED within each neighboring AS before comparing across ASes.
    std::unordered_map<Id, Id> minimum;
    for (auto &r : finalists) {
        auto m = r.path->med.value_or(0);
        auto [it, _] = minimum.emplace(r.path->neighbor(), m);
        it->second = std::min(it->second, m);
    }
    std::erase_if(finalists, [&](auto &r) {
        return r.path->med.value_or(0) > minimum.at(r.path->neighbor());
    });
    std::ranges::sort(finalists, {}, [](auto &r) {
        return std::tuple{r.internal, r.path->originator ? r.path->originator : r.router,
                          r.path->clusters.size(), r.peer};
    });
    Routes result;
    for (auto &r : finalists) {
        if (result.size() >= limit)
            break;
        auto &first = finalists.front();
        if (r.internal != first.internal || r.path->as != first.path->as ||
            r.path->med.value_or(0) != first.path->med.value_or(0))
            continue;
        if (std::ranges::none_of(result, [&](auto &x) { return x.path->hop == r.path->hop; }))
            result.push_back(r);
    }
    return result;
}
bool Table::recalc(const Prefix &p, Entry &e) {
    auto winner = select(e.in, reachable, limit);
    if (winner == e.best)
        return false;
    if (p.family == V4 && winner.empty() != e.best.empty()) {
        if (winner.empty())
            trie.erase(p.id(), p.bits);
        else
            trie.insert(p.id(), p.bits);
    }
    e.best = std::move(winner);
    return true;
}
bool Table::put(const Prefix &p, const Route &r) {
    auto &e = db[p];
    auto it = std::ranges::find(e.in, r.peer, &Route::peer);
    if (it == e.in.end()) {
        index[r.peer].insert(p);
        e.in.push_back(r);
    } else {
        if (*it == r)
            return false;
        *it = r;
    }
    return recalc(p, e);
}
bool Table::erase(const Prefix &p, Id peer) {
    auto it = db.find(p);
    if (it == db.end())
        return false;
    auto &e = it->second;
    if (!std::erase_if(e.in, [&](auto &r) { return r.peer == peer; }))
        return false;
    index[peer].erase(p);
    bool changed = recalc(p, e);
    if (e.in.empty())
        db.erase(it);
    return changed;
}
const Routes &Table::paths(const Prefix &p, bool all) const {
    static const Routes empty;
    auto it = db.find(p);
    return it == db.end() ? empty : all ? it->second.in : it->second.best;
}
const Keys &Table::from(Id peer) const {
    static const Keys empty;
    auto it = index.find(peer);
    return it == index.end() ? empty : it->second;
}
std::optional<Prefix> Table::lookup(Prefix p) const {
    if (p.family == V4) {
        int n = trie.lookup(p.id());
        if (n >= 0)
            return Prefix::ipv4(p.id(), n);
    }
    if (p.family == V6)
        for (int n = 128; n >= 0; --n) {
            p.bits = n;
            p.normalize();
            if (!paths(p).empty())
                return p;
        }
    return {};
}
} // namespace rc
