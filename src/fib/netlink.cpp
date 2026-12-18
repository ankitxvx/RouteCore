#include "fib/netlink.hpp"
#include <bit>
#include <cstring>
#include <ifaddrs.h>
#include <iostream>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sstream>
#include <sys/socket.h>
#include <unistd.h>
namespace rc {
static int netlink(unsigned groups) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    sockaddr_nl a{};
    a.nl_family = AF_NETLINK;
    a.nl_groups = groups;
    if (fd < 0 || bind(fd, (sockaddr *)&a, sizeof a) < 0)
        throw std::runtime_error("cannot bind rtnetlink");
    timeval timeout{0, 200000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    return fd;
}
Fib::Fib(unsigned t) : table(t) {
    if (t)
        fd = netlink(0);
    monitor = netlink(RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR);
    pollLinks();
}
Fib::~Fib() {
    for (auto &[p, h] : installed)
        change(p, {});
    if (fd >= 0)
        close(fd);
    close(monitor);
}
bool Fib::pollLinks() {
    char buf[8192];
    bool refresh = links.empty();
    while (recv(monitor, buf, sizeof buf, MSG_DONTWAIT) > 0)
        refresh = true;
    if (!refresh)
        return false;
    ifaddrs *list = nullptr;
    if (getifaddrs(&list))
        return false;
    links.clear();
    for (auto i = list; i; i = i->ifa_next) {
        if (!i->ifa_addr || !i->ifa_netmask || !(i->ifa_flags & IFF_UP) ||
            !(i->ifa_flags & IFF_RUNNING))
            continue;
        Prefix p;
        if (i->ifa_addr->sa_family == AF_INET) {
            auto addr = ((sockaddr_in *)i->ifa_addr)->sin_addr.s_addr;
            auto mask = ((sockaddr_in *)i->ifa_netmask)->sin_addr.s_addr;
            p = Prefix::ipv4(ntohl(addr), std::popcount(mask));
        } else if (i->ifa_addr->sa_family == AF_INET6) {
            p.family = V6;
            memcpy(p.data.data(), &((sockaddr_in6 *)i->ifa_addr)->sin6_addr, 16);
            for (auto b : ((sockaddr_in6 *)i->ifa_netmask)->sin6_addr.s6_addr)
                p.bits += std::popcount(b);
            p.normalize();
        } else
            continue;
        links.emplace_back(p, if_nametoindex(i->ifa_name));
    }
    freeifaddrs(list);
    return true;
}
unsigned Fib::interface(const Prefix &h) const {
    unsigned index = 0, n = 0;
    for (auto &[p, i] : links)
        if (p.contains(h) && p.bits >= n) {
            index = i;
            n = p.bits;
        }
    return index;
}
static void attribute(Bytes &b, unsigned type, const void *ptr, size_t size) {
    auto pos = b.size();
    b.resize(pos + RTA_SPACE(size));
    auto r = (rtattr *)(b.data() + pos);
    r->rta_type = type;
    r->rta_len = RTA_LENGTH(size);
    memcpy(RTA_DATA(r), ptr, size);
}
bool Fib::change(const Prefix &p, const std::vector<Prefix> &hops) {
    bool add = !hops.empty();
    Bytes msg(NLMSG_SPACE(sizeof(rtmsg)));
    auto r = (rtmsg *)NLMSG_DATA((nlmsghdr *)msg.data());
    r->rtm_family = p.family == V4 ? AF_INET : AF_INET6;
    r->rtm_dst_len = p.bits;
    r->rtm_table = table;
    r->rtm_protocol = RTPROT_BGP;
    r->rtm_type = RTN_UNICAST;
    r->rtm_scope = RT_SCOPE_UNIVERSE;
    unsigned len = p.family == V4 ? 4 : 16;
    attribute(msg, RTA_DST, p.data.data(), len);
    unsigned metric = 4271;
    attribute(msg, RTA_PRIORITY, &metric, sizeof metric);
    if (hops.size() == 1) {
        auto oif = interface(hops[0]);
        attribute(msg, RTA_OIF, &oif, sizeof oif);
        attribute(msg, RTA_GATEWAY, hops[0].data.data(), len);
    } else if (add) {
        Bytes multi;
        for (auto &h : hops) {
            auto off = multi.size();
            multi.resize(off + sizeof(rtnexthop));
            attribute(multi, RTA_GATEWAY, h.data.data(), len);
            auto nh = (rtnexthop *)(multi.data() + off);
            nh->rtnh_len = multi.size() - off;
            nh->rtnh_ifindex = interface(h);
        }
        attribute(msg, RTA_MULTIPATH, multi.data(), multi.size());
    }
    auto hdr = (nlmsghdr *)msg.data();
    hdr->nlmsg_len = msg.size();
    hdr->nlmsg_type = add ? RTM_NEWROUTE : RTM_DELROUTE;
    hdr->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (add ? NLM_F_REPLACE | NLM_F_CREATE : 0);
    static unsigned seq = 0;
    hdr->nlmsg_seq = ++seq;
    int error = 0;
    if (send(fd, msg.data(), msg.size(), 0) < 0)
        error = errno;
    else
        for (;;) {
            alignas(nlmsghdr) char reply[4096];
            int n = recv(fd, reply, sizeof reply, 0);
            if (n < 0) {
                error = errno;
                break;
            }
            auto h = (nlmsghdr *)reply;
            if (!NLMSG_OK(h, n) || h->nlmsg_seq != seq || h->nlmsg_type != NLMSG_ERROR)
                continue;
            error = -((nlmsgerr *)NLMSG_DATA(h))->error;
            break;
        }
    if (!error || (!add && error == ESRCH))
        return true;
    ++errors;
    std::cerr << "Netlink " << p.str() << " " << strerror(error) << '\n';
    return false;
}
void Fib::sync(const Prefix &p, const Routes &best) {
    if (!table || p.family == EVPN)
        return;
    std::vector<Prefix> hops;
    for (auto &r : best)
        if (r.peer)
            hops.push_back(r.path->hop);
    if (hops.empty() && !installed.contains(p))
        return;
    if (change(p, hops)) {
        if (hops.empty())
            installed.erase(p);
        else
            installed[p] = std::move(hops);
    }
}
std::string Fib::show() const {
    if (!table)
        return "FIB disabled\n";
    std::ostringstream out;
    out << "Table " << table << " (acknowledged)\n";
    for (auto &[p, h] : installed) {
        out << p.str();
        for (auto &n : h)
            out << " via " << n.str(false);
        out << '\n';
    }
    return out.str();
}
} // namespace rc
