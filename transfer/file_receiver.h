#pragma once

#include "../common/l2p_proto.h"
#include "../net/net_link.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <string>

struct ReceiveResult {
    std::filesystem::path output_path;
    uint64_t received_bytes = 0;
    uint64_t expected_bytes = 0;
    uint32_t received_pkts = 0;
    uint32_t expected_pkts = 0;
    uint8_t status = STATUS_OK;
};

class FileReceiver {
public:
    bool receive_file(NetLink& link,
                      const std::array<uint8_t, 6>& local_mac,
                      const std::filesystem::path& output_dir,
                      ReceiveResult& out_result,
                      std::string& err,
                      const std::atomic<bool>* cancel_flag = nullptr,
                      int session_timeout_ms = 10000);
};