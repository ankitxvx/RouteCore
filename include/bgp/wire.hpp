#pragma once
#include <algorithm>
#include <array>
#include <compare>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace rc {
using Bytes = std::vector<uint8_t>;
using View = std::span<const uint8_t>;
using Id = uint32_t;
enum Family : uint8_t { V4 = 1, V6 = 2, EVPN = 4 };
constexpr Family families[]{V4, V6, EVPN};
enum Message : uint8_t { Open = 1, Update = 2, Notification = 3, Keepalive = 4, Refresh = 5 };
struct Error : std::runtime_error {
    int code, sub;
    Bytes data;
    Error(int code, int sub, Bytes data = {})
        : std::runtime_error("BGP error " + std::to_string(code) + "/" + std::to_string(sub)),
          code(code), sub(sub), data(std::move(data)) {}
};
struct Prefix {
    Family family = V4;
    uint8_t bits = 0;
    // EVPN keys carry a route type in bits and the opaque payload in evpn.
    std::array<uint8_t, 16> data{};
    std::string evpn;
    auto operator<=>(const Prefix &) const = default;
    static Prefix parse(const std::string &);
    static Prefix ipv4(Id, unsigned len = 32);
    Id id() const;
    void normalize();
    bool contains(const Prefix &) const;
    std::string str(bool withLength = true) const;
};
struct Hash {
    size_t operator()(const Prefix &) const;
};
struct Segment {
    bool set = false;
    std::vector<Id> values;
    bool operator==(const Segment &) const = default;
};
struct Path {
    Prefix hop;
    uint32_t pref = 100;
    std::optional<uint32_t> med;
    uint8_t origin = 0;
    std::vector<Segment> as;
    Id originator = 0;
    std::vector<Id> clusters;
    Bytes transit;
    bool operator==(const Path &) const = default;
    bool has(Id) const;
    unsigned length() const;
    Id neighbor() const;
    void prepend(Id);
};
struct Hello {
    Id asn = 0, router = 0;
    uint16_t hold = 0;
    unsigned mp = 0, gr = 0, forwarding = 0;
    bool refresh = false, wide = false, restart = false;
    unsigned restartTime = 0;
};
struct Change {
    std::vector<Prefix> add, del;
    Path path;
    Prefix mpHop;
    unsigned eor = 0;
    bool treated = false;
};
void put(Bytes &, uint32_t, int width = 2);
void append(Bytes &, View);
Bytes frame(Message, View body = {});
size_t frameLength(View);
Bytes makeOpen(Id asn, Id router, uint16_t hold, unsigned mp, bool helper);
Hello readOpen(View body);
Bytes refresh(Family);
Family readRefresh(View);
Bytes endOfRib(Family);
Bytes encode(std::span<const Prefix>, const Path *path, bool internal, bool wide);
Change decode(View body, bool internal, bool wide);
} // namespace rc
