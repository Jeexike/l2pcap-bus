#include "../transfer/file_receiver.h"
#include "../transfer/file_sender.h"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>

namespace {

std::array<uint8_t, 6> parse_mac(const std::string& s) {
    std::array<uint8_t, 6> mac{};
    unsigned int b[6] = {0};
    if (std::sscanf(s.c_str(), "%x:%x:%x:%x:%x:%x",
                    &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6) {
        for (int i = 0; i < 6; ++i) {
            mac[i] = static_cast<uint8_t>(b[i]);
        }
    }
    return mac;
}

}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage:\n"
                  << "  " << argv[0] << " recv <iface> <local_mac> <out_dir>\n"
                  << "  " << argv[0] << " send <iface> <src_mac> <dst_mac> <session_id> <file_path>\n";
        return 1;
    }

    const std::string mode = argv[1];
    std::string err;

    if (mode == "recv" && argc >= 5) {
        NetLink link;
        if (!link.open(argv[2], err)) {
            std::cerr << "NetLink open failed: " << err << "\n";
            return 1;
        }

        FileReceiver receiver;
        ReceiveResult res{};
        if (!receiver.receive_file(link, parse_mac(argv[3]), argv[4], res, err)) {
            std::cerr << "Receive failed: " << err << "\n";
            return 1;
        }

        std::cout << "Saved: " << res.output_path
                  << " | bytes: " << res.received_bytes << "/" << res.expected_bytes
                  << " | pkts: " << res.received_pkts << "/" << res.expected_pkts << "\n";
        return 0;
    }

    if (mode == "send" && argc >= 7) {
        NetLink link;
        if (!link.open(argv[2], err)) {
            std::cerr << "NetLink open failed: " << err << "\n";
            return 1;
        }

        FileSender sender;
        if (!sender.send_file(link,
                               parse_mac(argv[4]),
                               parse_mac(argv[3]),
                               static_cast<uint32_t>(std::stoul(argv[5])),
                               argv[6],
                               err,
                               [](const TransferProgress& p, void*) {
                                   std::cout << "\rSent: " << p.bytes_sent << "/" << p.total_bytes << std::flush;
                               })) {
            std::cerr << "\nSend failed: " << err << "\n";
            return 1;
        }

        std::cout << "\nSend OK\n";
        return 0;
    }

    std::cerr << "Bad arguments\n";
    return 1;
}