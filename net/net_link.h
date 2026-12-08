#pragma once

#include <pcap.h>
#include <cstdint>
#include <string>
#include <vector>

struct NetInterfaceInfo {
    std::string name;
    std::string description;
};

class NetLink {
public:
    NetLink() = default;
    ~NetLink();

    NetLink(const NetLink&) = delete;
    NetLink& operator=(const NetLink&) = delete;

    NetLink(NetLink&& other) noexcept;
    NetLink& operator=(NetLink&& other) noexcept;

    static std::vector<NetInterfaceInfo> list_interfaces(std::string& err);

    bool open(const std::string& dev_name, std::string& err);
    void close();

    bool send_frame(const std::vector<uint8_t>& frame, std::string& err);

    // 1 - кадр получен, 0 - таймаут, -1 - ошибка pcap
    int poll_frame(const uint8_t*& out_data, size_t& out_len, std::string& err);

    bool is_open() const { return handle_ != nullptr; }

private:
    pcap_t* handle_ = nullptr;
};