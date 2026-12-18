#include "net/event_loop.hpp"
#include <cstring>
#include <iostream>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
namespace rc {
int controlSocket(bool server) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | (server ? SOCK_NONBLOCK : 0), 0);
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    const char *env = getenv("ROUTECORE_SOCKET");
    std::string name = env ? env : "routecore-" + std::to_string(geteuid());
    if (name.empty() || name.size() >= sizeof a.sun_path)
        throw std::runtime_error("invalid socket name");
    memcpy(a.sun_path + 1, name.data(), name.size());
    auto len = offsetof(sockaddr_un, sun_path) + 1 + name.size();
    if ((server ? bind(fd, (sockaddr *)&a, len) : connect(fd, (sockaddr *)&a, len)) < 0 ||
        (server && listen(fd, 32) < 0))
        throw std::runtime_error("control socket " + name + ": " + strerror(errno));
    return fd;
}
} // namespace rc
int main(int argc, char **argv) {
    try {
        if (argc == 3 && (std::string(argv[1]) == "run" || std::string(argv[1]) == "check")) {
            auto config = rc::Config::read(argv[2]);
            if (std::string(argv[1]) == "check") {
                std::cout << "configuration valid\n";
                return 0;
            }
            return rc::serve(std::move(config), rc::controlSocket(true));
        }
        if (argc >= 3 && (std::string(argv[1]) == "show" || std::string(argv[1]) == "refresh")) {
            std::string cmd = argv[1];
            for (int i = 2; i < argc; ++i)
                cmd += " " + std::string(argv[i]);
            cmd += '\n';
            int fd = rc::controlSocket(false);
            if (send(fd, cmd.data(), cmd.size(), MSG_NOSIGNAL) != ssize_t(cmd.size()))
                return 1;
            char b[8192];
            ssize_t n;
            bool ok = false;
            while ((n = read(fd, b, sizeof b)) > 0) {
                std::cout.write(b, n);
                ok = true;
            }
            return ok && n == 0 ? 0 : 1;
        }
        std::cerr
            << "usage: routecore run|check FILE\n       routecore show bgp "
               "summary|neighbors|routes\n       routecore show bgp prefix|explain IP_OR_CIDR\n"
               "       routecore show fib|statistics\n "
               "      routecore refresh PEER\n";
        return 2;
    } catch (const std::exception &e) {
        std::cerr << "routecore: " << e.what() << '\n';
        return 1;
    }
}
