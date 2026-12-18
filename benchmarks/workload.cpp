#include "rib/table.hpp"
#include <benchmark/benchmark.h>
#include <chrono>
#include <random>
using namespace rc;
using Clock = std::chrono::steady_clock;
static constexpr unsigned count = 1000000;
static void lookup(benchmark::State &state) {
    Patricia trie;
    for (unsigned i = 0; i < count; ++i)
        trie.insert(i << 8, 24);
    std::mt19937 rng(4271);
    std::vector<Id> keys;
    for (unsigned i = 0; i < 65536; ++i)
        keys.push_back(((rng() % count) << 8) | 17);
    size_t n = 0;
    for (auto _ : state) {
        auto v = trie.lookup(keys[n++ & 65535]);
        benchmark::DoNotOptimize(v);
    }
    state.SetItemsProcessed(state.iterations());
    std::vector<double> ns;
    for (auto k : keys) {
        auto before = Clock::now();
        auto v = trie.lookup(k);
        benchmark::DoNotOptimize(v);
        ns.push_back(std::chrono::duration<double, std::nano>(Clock::now() - before).count());
    }
    std::ranges::sort(ns);
    for (int p : {50, 90, 95, 99})
        state.counters["p" + std::to_string(p) + "_ns"] = ns[ns.size() * p / 100];
}
static Route candidate(Id id) {
    auto p = std::make_shared<Path>();
    p->hop = Prefix::ipv4(id);
    p->prepend(65000 + id);
    return {id, id, false, false, false, p};
}
static void insert(benchmark::State &state) {
    auto r = candidate(1);
    for (auto _ : state) {
        auto t = std::make_unique<Table>();
        for (unsigned i = 0; i < count; ++i)
            t->put(Prefix::ipv4(i << 8, 24), r);
        benchmark::DoNotOptimize(t);
        state.PauseTiming();
        t.reset();
        state.ResumeTiming();
    }
    state.SetItemsProcessed(count * state.iterations());
}
static void update(benchmark::State &state) {
    std::vector<Prefix> batch;
    for (unsigned i = 0; i < 256; ++i)
        batch.push_back(Prefix::ipv4(i << 8, 24));
    auto r = candidate(1);
    auto msg = encode(batch, r.path.get(), false, true);
    for (auto _ : state) {
        auto c = decode(View(msg).subspan(19), false, true);
        benchmark::DoNotOptimize(c);
    }
    state.SetItemsProcessed(256 * state.iterations());
}
static void failover(benchmark::State &state) {
    Table t;
    auto old = candidate(1), alt = candidate(2);
    std::vector<Prefix> keys;
    for (unsigned i = 0; i < 10000; ++i) {
        keys.push_back(Prefix::ipv4(i << 8, 24));
        t.put(keys.back(), alt);
    }
    for (auto _ : state) {
        state.PauseTiming();
        for (auto &k : keys)
            t.put(k, old);
        state.ResumeTiming();
        for (auto &k : keys)
            t.erase(k, old.peer);
    }
}
BENCHMARK(lookup);
BENCHMARK(insert)->Iterations(1)->Unit(benchmark::kMillisecond);
BENCHMARK(update);
BENCHMARK(failover)->Unit(benchmark::kMillisecond);
