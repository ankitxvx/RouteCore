#include "net/event_loop.hpp"
#include "fib/netlink.hpp"
#include <arpa/inet.h>
#include <chrono>
#include <csignal>
#include <cstring>
#include <iostream>
#include <sstream>
#include <sys/epoll.h>
#include <unistd.h>
namespace rc {
using Clock = std::chrono::steady_clock;
using Time = Clock::time_point;
using namespace std::chrono_literals;
using std::chrono::seconds;
static volatile sig_atomic_t stopping = 0;
static void stop(int) { stopping = 1; }
enum State { Idle, Connect, Active, OpenSent, OpenConfirm, Established };
static const char *names[] = {"Idle",     "Connect",     "Active",
                              "OpenSent", "OpenConfirm", "Established"};
static sockaddr_in address(Id ip, unsigned port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(ip);
    a.sin_port = htons(port);
    return a;
}
static int tcp(Id ip, unsigned port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    auto a = address(ip, port);
    if (bind(fd, (sockaddr *)&a, sizeof a) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}
struct Peer {
    Neighbor cfg;
    State state = Idle;
    int fd = -1;
    Time retry{};
    Hello hello;
    unsigned hold = 0, af = 0;
    Id local = 0;
    Time deadline{}, keep{};
    std::string reason = "-";
    unsigned long rx = 0, tx = 0, resets = 0;
    std::unordered_map<Prefix, Path, Hash> out;
    explicit Peer(Neighbor n) : cfg(std::move(n)) {}
};
struct Channel {
    Peer *peer = nullptr;
    bool outbound = false;
    Bytes input, output;
    size_t sent = 0;
    Time expires = Clock::now() + 10s;
    bool done = false, overflow = false;
};
struct Engine {
    Config c;
    Fib fib;
    Table rib;
    std::unordered_map<Id, Peer> peers;
    std::unordered_map<int, Channel> sockets;
    int ep = epoll_create1(EPOLL_CLOEXEC), listener, control;
    unsigned long updates = 0, withdrawals = 0, changes = 0, treated = 0, rejected = 0;
    Engine(Config cfg, int cli)
        : c(std::move(cfg)), fib(c.table),
          rib(c.ecmp, [this](auto &h) { return fib.reachable(h); }),
          listener(tcp(c.listen, c.port)), control(cli) {
        if (listener < 0 || listen(listener, 256) < 0)
            throw std::runtime_error("cannot listen on BGP address and port");
        for (auto &n : c.peers)
            peers.try_emplace(n.ip, n);
        for (auto &[p, path] : c.networks)
            rib.put(p, Route{0, c.router, false, false, false, std::make_shared<Path>(path)});
        watch(listener, true);
        watch(control, true);
    }
    void watch(int fd, bool add = false, bool write = false) {
        epoll_event e{};
        e.data.fd = fd;
        e.events = EPOLLIN | (write ? unsigned(EPOLLOUT) : 0u);
        if (epoll_ctl(ep, add ? EPOLL_CTL_ADD : EPOLL_CTL_MOD, fd, &e) < 0)
            throw std::runtime_error(strerror(errno));
    }
    void queue(int fd, View b) {
        auto &s = sockets.at(fd);
        if (s.output.size() - s.sent + b.size() > 64 * 1024 * 1024) {
            s.overflow = true;
            return;
        }
        if (s.sent > 65536) {
            s.output.erase(s.output.begin(), s.output.begin() + s.sent);
            s.sent = 0;
        }
        append(s.output, b);
        watch(fd, false, true);
        if (s.peer)
            ++s.peer->tx;
    }
    void publish(Peer &p, const Prefix &key, bool force = false) {
        if (p.state != Established || !(key.family & p.af))
            return;
        auto next = advertise(c, p.cfg, p.local, p.hello.router, key, rib.paths(key));
        auto old = p.out.find(key);
        if (!next && old == p.out.end())
            return;
        if (next && old != p.out.end() && *next == old->second && !force)
            return;
        try {
            queue(p.fd,
                  encode({&key, 1}, next ? &*next : nullptr, c.asn == p.cfg.asn, p.hello.wide));
            if (next)
                p.out[key] = std::move(*next);
            else
                p.out.erase(key);
        } catch (const Error &) {
            sockets.at(p.fd).overflow = true;
        }
    }
    void changed(const Prefix &key) {
        ++changes;
        fib.sync(key, rib.paths(key));
        for (auto &[_, p] : peers)
            publish(p, key);
    }
    void drop(int fd, std::string reason, const Error *error = nullptr) {
        auto it = sockets.find(fd);
        if (it == sockets.end())
            return;
        auto p = it->second.peer;
        if (error && p) {
            Bytes body{uint8_t(error->code), uint8_t(error->sub)};
            append(body, error->data);
            auto msg = frame(Notification, body);
            send(fd, msg.data(), msg.size(), MSG_NOSIGNAL);
        }
        close(fd);
        sockets.erase(it);
        if (!p || p->fd != fd)
            return;
        p->fd = -1;
        p->state = Active;
        p->reason = std::move(reason);
        p->out.clear();
        ++p->resets;
        p->retry = Clock::now() + seconds(c.retry);
        auto id = p->cfg.ip;
        auto lost = rib.from(id);
        for (auto &key : lost)
            if (rib.erase(key, id))
                changed(key);
    }
    void open(int fd) {
        auto &s = sockets.at(fd);
        auto &p = *s.peer;
        queue(fd, makeOpen(c.asn, c.router, c.hold, p.cfg.af, false));
        s.expires = Clock::now() + seconds(240);
        if (p.fd == fd) {
            p.state = OpenSent;
            p.deadline = s.expires;
        }
    }
    void start(Peer &p) {
        auto fd = tcp(p.cfg.source ? p.cfg.source : c.listen, 0);
        auto a = address(p.cfg.ip, p.cfg.port);
        if (fd < 0 || (connect(fd, (sockaddr *)&a, sizeof a) < 0 && errno != EINPROGRESS)) {
            if (fd >= 0)
                close(fd);
            p.state = Active;
            p.retry = Clock::now() + seconds(c.retry);
            p.reason = "connect failed";
            return;
        }
        p.fd = fd;
        p.state = Connect;
        p.deadline = Clock::now() + 10s;
        auto &s = sockets[fd];
        s.peer = &p;
        s.outbound = true;
        watch(fd, true, true);
    }
    void acceptOne(bool cli) {
        sockaddr_storage remote{};
        socklen_t size = sizeof remote;
        auto fd = accept4(cli ? control : listener, (sockaddr *)&remote, &size,
                          SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0)
            return;
        if (cli) {
            ucred u{};
            size = sizeof u;
            if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &u, &size) || u.uid != geteuid()) {
                close(fd);
                return;
            }
            sockets.try_emplace(fd);
            watch(fd, true);
            return;
        }
        auto id = ntohl(((sockaddr_in *)&remote)->sin_addr.s_addr);
        auto it = peers.find(id);
        if (it == peers.end() || it->second.state == Established ||
            sockets.size() > peers.size() * 2 + 32) {
            close(fd);
            return;
        }
        auto &p = it->second;
        auto &s = sockets[fd];
        s.peer = &p;
        watch(fd, true);
        if (p.fd < 0)
            p.fd = fd;
        open(fd);
    }
    void dump(Peer &p, unsigned af) {
        rib.each([&](const Prefix &k, const Routes &) {
            if (k.family & af)
                publish(p, k, true);
        });
        for (auto f : families)
            if (af & p.af & f)
                queue(p.fd, endOfRib(f));
    }
    void receive(int fd, Message type, View body) {
        auto &s = sockets.at(fd);
        auto &p = *s.peer;
        ++p.rx;
        if (type == Notification) {
            drop(fd, "notification " + std::to_string(body[0]) + "/" + std::to_string(body[1]));
            return;
        }
        if (p.fd != fd || p.state == OpenSent) {
            if (type != Open)
                throw Error(5, 1);
            auto h = readOpen(body);
            if (h.asn != p.cfg.asn)
                throw Error(2, 2);
            if (h.router == c.router)
                throw Error(2, 3);
            if (p.fd != fd && p.fd >= 0) {
                // On a simultaneous open, the higher router ID keeps its outgoing socket.
                if (p.state == Established || sockets.at(p.fd).outbound == (c.router > h.router))
                    throw Error(6, 7);
                Error collision(6, 7);
                drop(p.fd, "collision", &collision);
            }
            p.fd = fd;
            p.hello = h;
            p.hold = std::min<unsigned>(h.hold, c.hold);
            p.af = V4 | (h.mp & p.cfg.af);
            sockaddr_in a{};
            socklen_t len = sizeof a;
            getsockname(fd, (sockaddr *)&a, &len);
            p.local = ntohl(a.sin_addr.s_addr);
            p.state = OpenConfirm;
            queue(fd, frame(Keepalive));
            p.keep = Clock::now() + seconds(p.hold / 3);
        } else if (p.state == OpenConfirm) {
            if (type != Keepalive)
                throw Error(5, 2);
            p.state = Established;
            dump(p, p.af);
        } else if (p.state == Established) {
            if (type == Refresh && p.hello.refresh) {
                auto f = readRefresh(body);
                if (f & p.af)
                    dump(p, f);
                return;
            }
            if (type == Update) {
                ++updates;
                bool internal = c.asn == p.cfg.asn;
                auto m = decode(body, internal, p.hello.wide);
                treated += m.treated;
                auto remove = [&](auto &k) {
                    if (rib.erase(k, p.cfg.ip))
                        changed(k);
                };
                for (auto &k : m.del) {
                    ++withdrawals;
                    remove(k);
                }
                bool loop = m.path.has(c.asn) || (!internal && m.path.neighbor() != p.cfg.asn) ||
                            m.path.originator == c.router ||
                            std::ranges::find(m.path.clusters, c.cluster) != m.path.clusters.end();
                std::shared_ptr<Path> shared[5];
                for (auto &k : m.add) {
                    Path path = m.path;
                    if (k.family != V4)
                        path.hop = m.mpHop;
                    if (!(p.af & k.family) || loop || !c.apply(p.cfg.in, k, path)) {
                        ++rejected;
                        remove(k);
                        continue;
                    }
                    auto &ptr = shared[k.family];
                    if (!ptr || *ptr != path)
                        ptr = std::make_shared<Path>(std::move(path));
                    if (rib.put(
                            k, Route{p.cfg.ip, p.hello.router, internal, p.cfg.client, false, ptr}))
                        changed(k);
                }
            } else if (type != Keepalive)
                throw Error(5, 3);
        } else
            throw Error(5, 0);
        p.deadline = p.hold ? Clock::now() + seconds(p.hold) : Time::max();
    }

    std::string command(const std::string &cmd) {
        std::ostringstream o;
        if (cmd == "show bgp summary" || cmd == "show bgp neighbors") {
            o << "Peer AS State Received Sent In Out Hold Last-reset\n";
            for (auto &[id, p] : peers) {
                o << Prefix::ipv4(id).str(false) << ' ' << p.cfg.asn << ' ' << names[p.state] << ' '
                  << p.rx << ' ' << p.tx << ' ' << rib.from(id).size() << ' ' << p.out.size() << ' '
                  << p.hold << ' ' << p.reason << '\n';
                if (cmd.ends_with("neighbors"))
                    o << "  Router ID " << Prefix::ipv4(p.hello.router).str(false) << " local "
                      << Prefix::ipv4(p.local).str(false) << " resets " << p.resets
                      << " route-refresh " << p.hello.refresh << " AS4 " << p.hello.wide << '\n';
            }
        } else if (cmd == "show fib")
            return fib.show();
        else if (cmd == "show statistics")
            o << "prefixes " << rib.size() << " updates " << updates << " withdrawals "
              << withdrawals << " changes " << changes << " rejected " << rejected << " treated "
              << treated << " fib-errors " << fib.errors << '\n';
        else if (cmd == "show bgp routes" || cmd.starts_with("show bgp prefix ") ||
                 cmd.starts_with("show bgp explain ")) {
            o << "  Prefix Peer Next-hop LocalPref MED Origin AS-path\n";
            auto list = [&](const Prefix &k, const Routes &best) {
                for (auto &r : rib.paths(k, true)) {
                    o << (std::ranges::find(best, r.peer, &Route::peer) != best.end() ? "* " : "  ")
                      << k.str() << ' ' << (r.peer ? Prefix::ipv4(r.peer).str(false) : "local")
                      << ' ' << r.path->hop.str(false) << ' ' << r.path->pref << ' '
                      << r.path->med.value_or(0) << ' ' << int(r.path->origin);
                    for (auto &s : r.path->as) {
                        if (s.set)
                            o << " {";
                        for (auto as : s.values)
                            o << ' ' << as;
                        if (s.set)
                            o << " }";
                    }
                    o << '\n';
                }
            };
            if (cmd == "show bgp routes")
                rib.each(list);
            else {
                bool explain = cmd.starts_with("show bgp explain ");
                auto key = cmd.substr(explain ? sizeof("show bgp explain ") - 1
                                              : sizeof("show bgp prefix ") - 1);
                auto k = Prefix::parse(key);
                if (key.find('/') == key.npos && k.family != EVPN) {
                    auto hit = rib.lookup(k);
                    if (!hit)
                        return "no match\n";
                    k = *hit;
                }
                if (explain)
                    return rib.explain(k);
                list(k, rib.paths(k));
            }
        } else if (cmd.starts_with("refresh ")) {
            auto &p = peers.at(Prefix::parse(cmd.substr(8)).id());
            if (p.state != Established || !p.hello.refresh)
                return "refresh unavailable\n";
            for (auto f : families)
                if (p.af & f)
                    queue(p.fd, refresh(f));
            return "requested\n";
        } else
            return "unknown command\n";
        return o.str();
    }

    void io(int fd, unsigned events) {
        auto &s = sockets.at(fd);
        if (s.peer && s.peer->fd == fd && s.peer->state == Connect) {
            int error = 0;
            socklen_t size = sizeof error;
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) || error) {
                drop(fd, "connect failed");
                return;
            }
            open(fd);
        }
        if ((events & EPOLLIN) && !s.done) {
            uint8_t buf[16384];
            auto n = recv(fd, buf, sizeof buf, 0);
            if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
                drop(fd, "TCP closed");
                return;
            }
            if (n > 0)
                append(s.input, {buf, size_t(n)});
            if (!s.peer) {
                if (s.input.size() > 1024) {
                    drop(fd, "command too long");
                    return;
                }
                auto end = std::ranges::find(s.input, '\n');
                if (end != s.input.end()) {
                    std::string answer;
                    try {
                        answer = command(std::string(s.input.begin(), end));
                    } catch (const std::exception &) {
                        answer = "invalid argument\n";
                    }
                    queue(fd, {(const uint8_t *)answer.data(), answer.size()});
                    s.done = true;
                }
            } else {
                View input(s.input);
                size_t used = 0;
                while (auto len = frameLength(input)) {
                    if (len > input.size())
                        break;
                    receive(fd, Message(input[18]), input.subspan(19, len - 19));
                    if (!sockets.contains(fd))
                        return;
                    used += len;
                    input = input.subspan(len);
                }
                s.input.erase(s.input.begin(), s.input.begin() + used);
            }
        }
        if ((events & EPOLLOUT) && s.sent < s.output.size()) {
            auto n = send(fd, s.output.data() + s.sent, s.output.size() - s.sent, MSG_NOSIGNAL);
            if (n < 0 && errno != EAGAIN && errno != EINTR) {
                drop(fd, "write failed");
                return;
            }
            if (n > 0)
                s.sent += n;
            if (s.sent == s.output.size()) {
                if (s.done) {
                    drop(fd, "done");
                    return;
                }
                s.output.clear();
                s.sent = 0;
                watch(fd);
            }
        }
        if (events & (EPOLLERR | EPOLLHUP))
            drop(fd, "TCP failure");
    }
    void tick() {
        auto now = Clock::now();
        if (fib.pollLinks())
            rib.each([&](auto &k, auto &) {
                rib.recompute(k);
                changed(k);
            });
        std::vector<int> expired;
        for (auto &[fd, s] : sockets)
            if (s.overflow || ((!s.peer || s.peer->fd != fd) && now >= s.expires))
                expired.push_back(fd);
        for (auto fd : expired)
            drop(fd, "queue or timeout");
        for (auto &[_, p] : peers) {
            if (p.fd < 0) {
                if (!p.cfg.passive && now >= p.retry)
                    start(p);
                continue;
            }
            if (now >= p.deadline) {
                Error hold(4, 0);
                drop(p.fd, p.state == Connect ? "connect timeout" : "hold expired",
                     p.state == Connect ? nullptr : &hold);
            } else if (p.state >= OpenConfirm && p.hold && now >= p.keep) {
                queue(p.fd, frame(Keepalive));
                p.keep = now + seconds(p.hold / 3);
            }
        }
    }
    void run() {
        std::signal(SIGTERM, stop);
        std::signal(SIGINT, stop);
        Time next{};
        while (!stopping) {
            if (Clock::now() >= next) {
                tick();
                next = Clock::now() + 100ms;
            }
            epoll_event events[128];
            int count = epoll_wait(ep, events, 128, 100);
            if (count < 0 && errno != EINTR)
                throw std::runtime_error("epoll_wait failed");
            for (int i = 0; i < count; ++i) {
                int fd = events[i].data.fd;
                if (fd == control || fd == listener)
                    acceptOne(fd == control);
                else if (sockets.contains(fd)) {
                    try {
                        io(fd, events[i].events);
                    } catch (const Error &e) {
                        drop(fd, e.what(), &e);
                    }
                }
            }
        }
    }
};
int serve(Config c, int fd) {
    Engine(std::move(c), fd).run();
    return 0;
}
} // namespace rc
