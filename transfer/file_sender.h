#pragma once

#include "../common/l2p_proto.h"
#include "../net/net_link.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <string>

struct TransferProgress {
    uint64_t bytes_sent = 0;
    uint64_t total_bytes = 0;
};

class FileSender {
public:
    using ProgressCallback = void (*)(const TransferProgress&, void* user_data);

    bool send_file(NetLink& link,
                   const std::array<uint8_t, 6>& dst_mac,
                   const std::array<uint8_t, 6>& src_mac,
                   uint32_t session_id,
                   const std::filesystem::path& file_path,
                   std::string& err,
                   ProgressCallback on_progress = nullptr,
                   void* user_data = nullptr,
                   const std::atomic<bool>* cancel_flag = nullptr,
                   int ack_timeout_ms = 5000);
};