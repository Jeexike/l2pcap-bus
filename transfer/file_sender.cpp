#include "file_sender.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <fstream>
#include <vector>

namespace {

std::vector<uint8_t> build_start_payload(const std::string& filename, uint64_t file_size) {
    const uint16_t name_len = static_cast<uint16_t>(std::min<size_t>(filename.size(), 65535));
    const uint16_t name_len_net = htons(name_len);
    const uint64_t size_net = htonll_u64(file_size);

    std::vector<uint8_t> payload(sizeof(size_net) + sizeof(name_len_net) + name_len);
    std::memcpy(payload.data(), &size_net, sizeof(size_net));
    std::memcpy(payload.data() + sizeof(size_net), &name_len_net, sizeof(name_len_net));
    if (name_len > 0) {
        std::memcpy(payload.data() + sizeof(size_net) + sizeof(name_len_net),
                    filename.data(), name_len);
    }
    return payload;
}

bool is_cancelled(const std::atomic<bool>* cancel_flag) {
    return cancel_flag != nullptr && cancel_flag->load(std::memory_order_relaxed);
}

} 

bool FileSender::send_file(NetLink& link,
                           const std::array<uint8_t, 6>& dst_mac,
                           const std::array<uint8_t, 6>& src_mac,
                           uint32_t session_id,
                           const std::filesystem::path& file_path,
                           std::string& err,
                           ProgressCallback on_progress,
                           void* user_data,
                           const std::atomic<bool>* cancel_flag,
                           int ack_timeout_ms) {
    err.clear();

    if (!link.is_open()) {
        err = "NetLink is not open";
        return false;
    }

    std::error_code ec;
    const uint64_t total_bytes = std::filesystem::file_size(file_path, ec);
    if (ec) {
        err = "Failed to get file size: " + ec.message();
        return false;
    }

    std::ifstream ifs(file_path, std::ios::binary);
    if (!ifs.is_open()) {
        err = "Failed to open file for reading";
        return false;
    }

    const std::string filename = file_path.filename().string();
    const auto start_payload = build_start_payload(filename, total_bytes);
    if (start_payload.size() > L2P_MAX_DATA) {
        err = "File metadata exceeds L2P_MAX_DATA";
        return false;
    }

    const uint32_t total_data_pkts =
        total_bytes == 0 ? 0 : static_cast<uint32_t>((total_bytes + L2P_MAX_DATA - 1) / L2P_MAX_DATA);

    uint32_t seq = 0;
    const auto start_frame = make_frame(
        dst_mac.data(), src_mac.data(), MsgType::START, session_id, seq++, total_data_pkts,
        start_payload.data(), static_cast<uint16_t>(start_payload.size()));
    if (!link.send_frame(start_frame, err)) {
        return false;
    }

    std::vector<uint8_t> chunk(L2P_MAX_DATA);
    uint64_t bytes_sent = 0;

    while (ifs) {
        if (is_cancelled(cancel_flag)) {
            err = "Transfer cancelled";
            return false;
        }

        ifs.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(chunk.size()));
        const auto read_count = static_cast<size_t>(ifs.gcount());
        if (read_count == 0) {
            break;
        }

        const auto data_frame = make_frame(
            dst_mac.data(), src_mac.data(), MsgType::DATA, session_id, seq++, total_data_pkts,
            chunk.data(), static_cast<uint16_t>(read_count));
        if (!link.send_frame(data_frame, err)) {
            return false;
        }

        bytes_sent += read_count;
        if (on_progress) {
            on_progress(TransferProgress{bytes_sent, total_bytes}, user_data);
        }
    }

    const auto fin_frame = make_frame(
        dst_mac.data(), src_mac.data(), MsgType::FIN, session_id, seq++, total_data_pkts,
        nullptr, 0);
    if (!link.send_frame(fin_frame, err)) {
        return false;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ack_timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (is_cancelled(cancel_flag)) {
            err = "Transfer cancelled while waiting for ACK_META";
            return false;
        }

        const uint8_t* raw = nullptr;
        size_t len = 0;
        std::string poll_err;
        const int pr = link.poll_frame(raw, len, poll_err);
        if (pr < 0) {
            err = poll_err;
            return false;
        }
        if (pr == 0) {
            continue;
        }

        EthHeader eth{};
        FrameHeader hdr{};
        const uint8_t* payload = nullptr;
        bool crc_ok = false;
        if (!parse_frame(raw, len, eth, hdr, payload, crc_ok) || !crc_ok) {
            continue;
        }

        if (ntohl(hdr.session_id) == session_id &&
            static_cast<MsgType>(hdr.type) == MsgType::ACK_META) {
            if (payload != nullptr && hdr.payload_len >= sizeof(ConsumerMeta)) {
                ConsumerMeta meta{};
                std::memcpy(&meta, payload, sizeof(ConsumerMeta));
                if (meta.status == STATUS_BAD_CRC) {
                    err = "Consumer reported bad CRC";
                    return false;
                }
                if (meta.status == STATUS_INCOMPLETE) {
                    err = "Consumer reported incomplete transfer";
                    return false;
                }
            }
            return true;
        }
    }

    err = "Timed out waiting for ACK_META";
    return false;
}