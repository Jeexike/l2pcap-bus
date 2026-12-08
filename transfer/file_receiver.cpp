#include "file_receiver.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <fstream>
#include <unordered_set>

namespace {

bool is_cancelled(const std::atomic<bool>* cancel_flag) {
    return cancel_flag != nullptr && cancel_flag->load(std::memory_order_relaxed);
}

std::string sanitize_filename(const std::string& raw_name) {
    const std::filesystem::path p(raw_name);
    std::string clean = p.filename().string();
    if (clean.empty() || clean == "." || clean == "..") {
        clean = "received.bin";
    }
    return clean;
}

bool parse_start_payload(const uint8_t* payload,
                         uint16_t payload_len,
                         std::string& out_name,
                         uint64_t& out_size) {
    constexpr size_t kMinLen = sizeof(uint64_t) + sizeof(uint16_t);
    if (payload == nullptr || payload_len < kMinLen) {
        return false;
    }

    uint64_t size_net = 0;
    uint16_t name_len_net = 0;
    std::memcpy(&size_net, payload, sizeof(size_net));
    std::memcpy(&name_len_net, payload + sizeof(size_net), sizeof(name_len_net));

    const uint16_t name_len = ntohs(name_len_net);
    if (kMinLen + static_cast<size_t>(name_len) > payload_len) {
        return false;
    }

    out_size = htonll_u64(size_net);
    out_name.assign(reinterpret_cast<const char*>(payload + kMinLen), name_len);
    return true;
}

bool send_ack_meta(NetLink& link,
                   const std::array<uint8_t, 6>& dst_mac,
                   const std::array<uint8_t, 6>& src_mac,
                   uint32_t session_id,
                   uint32_t acked_seq,
                   uint32_t received_pkts,
                   uint32_t expected_pkts,
                   uint64_t received_bytes,
                   uint8_t status,
                   uint8_t crc_ok,
                   std::string& err) {
    ConsumerMeta meta{};
    meta.acked_seq = acked_seq;
    meta.received_pkts = received_pkts;
    meta.expected_pkts = expected_pkts;
    meta.received_bytes = htonll_u64(received_bytes);
    meta.status = status;
    meta.crc_ok = crc_ok;
    meta.pad = 0;

    const auto frame = make_frame(
        dst_mac.data(),
        src_mac.data(),
        MsgType::ACK_META,
        session_id,
        acked_seq,
        expected_pkts,
        reinterpret_cast<const uint8_t*>(&meta),
        static_cast<uint16_t>(sizeof(meta)));

    return link.send_frame(frame, err);
}

} // namespace

bool FileReceiver::receive_file(NetLink& link,
                                const std::array<uint8_t, 6>& local_mac,
                                const std::filesystem::path& output_dir,
                                ReceiveResult& out_result,
                                std::string& err,
                                const std::atomic<bool>* cancel_flag,
                                int session_timeout_ms) {
    err.clear();
    out_result = ReceiveResult{};

    if (!link.is_open()) {
        err = "NetLink is not open";
        return false;
    }

    std::error_code ec;
    std::filesystem::create_directories(output_dir, ec);
    if (ec) {
        err = "Failed to create output directory: " + ec.message();
        return false;
    }

    bool active_session = false;
    uint32_t session_id = 0;
    std::array<uint8_t, 6> peer_mac{};
    uint64_t expected_bytes = 0;
    uint32_t expected_pkts = 0;
    uint64_t received_bytes = 0;
    std::unordered_set<uint32_t> seen_data_seqs;
    std::ofstream ofs;
    std::filesystem::path target_path;

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(session_timeout_ms);

    while (std::chrono::steady_clock::now() < deadline) {
        if (is_cancelled(cancel_flag)) {
            err = "Receive cancelled";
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
        if (!parse_frame(raw, len, eth, hdr, payload, crc_ok)) {
            continue;
        }

        const auto msg_type = static_cast<MsgType>(hdr.type);
        const uint32_t frame_session = ntohl(hdr.session_id);
        const uint32_t frame_seq = ntohl(hdr.seq);
        const uint32_t frame_total = ntohl(hdr.total);
        const uint16_t frame_payload_len = ntohs(hdr.payload_len);

        if (!crc_ok) {
            if (active_session && frame_session == session_id) {
                std::string ack_err;
                send_ack_meta(link, peer_mac, local_mac, session_id, frame_seq,
                              static_cast<uint32_t>(seen_data_seqs.size()),
                              expected_pkts, received_bytes, STATUS_BAD_CRC, 0, ack_err);
            }
            continue;
        }

        if (msg_type == MsgType::START) {
            if (active_session) {
                continue;
            }
            std::string raw_name;
            uint64_t file_sz = 0;
            if (!parse_start_payload(payload, frame_payload_len, raw_name, file_sz)) {
                err = "Invalid START payload";
                return false;
            }

            target_path = output_dir / sanitize_filename(raw_name);
            ofs.open(target_path, std::ios::binary | std::ios::trunc);
            if (!ofs.is_open()) {
                err = "Failed to open output file for writing";
                return false;
            }

            active_session = true;
            session_id = frame_session;
            std::memcpy(peer_mac.data(), eth.src, sizeof(peer_mac));
            expected_bytes = file_sz;
            expected_pkts = frame_total;
            received_bytes = 0;
            seen_data_seqs.clear();
            continue;
        }

        if (!active_session || frame_session != session_id) {
            continue;
        }

        if (msg_type == MsgType::DATA) {
            if (frame_payload_len > L2P_MAX_DATA) {
                continue;
            }
            if (seen_data_seqs.insert(frame_seq).second) {
                if (frame_payload_len > 0 && payload != nullptr) {
                    ofs.write(reinterpret_cast<const char*>(payload), frame_payload_len);
                    if (!ofs) {
                        err = "Failed writing data chunk to file";
                        return false;
                    }
                    received_bytes += frame_payload_len;
                }
            }
        } else if (msg_type == MsgType::FIN) {
            ofs.flush();
            ofs.close();

            const uint32_t unique_pkts = static_cast<uint32_t>(seen_data_seqs.size());
            const bool complete = (unique_pkts >= expected_pkts) && (received_bytes >= expected_bytes);
            const uint8_t status = complete ? STATUS_OK : STATUS_INCOMPLETE;

            std::string ack_err;
            if (!send_ack_meta(link, peer_mac, local_mac, session_id, frame_seq,
                               unique_pkts, expected_pkts, received_bytes, status, 1, ack_err)) {
                err = "Failed to send ACK_META: " + ack_err;
                return false;
            }

            out_result.output_path = target_path;
            out_result.received_bytes = received_bytes;
            out_result.expected_bytes = expected_bytes;
            out_result.received_pkts = unique_pkts;
            out_result.expected_pkts = expected_pkts;
            out_result.status = status;

            if (!complete) {
                err = "Transfer incomplete on FIN";
                return false;
            }
            return true;
        }
    }

    if (ofs.is_open()) {
        ofs.close();
    }
    err = "Timed out waiting for file transfer";
    return false;
}