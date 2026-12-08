#include "../net/net_link.h"
#include "../common/l2p_proto.h"

#include <cstdio>

NetLink::~NetLink() {
    close();
}

NetLink::NetLink(NetLink&& other) noexcept : handle_(other.handle_) {
    other.handle_ = nullptr;
}

NetLink& NetLink::operator=(NetLink&& other) noexcept {
    if (this != &other) {
        close();
        handle_ = other.handle_;
        other.handle_ = nullptr;
    }
    return *this;
}

std::vector<NetInterfaceInfo> NetLink::list_interfaces(std::string& err) {
    err.clear();
    std::vector<NetInterfaceInfo> result;

    pcap_if_t* alldevs = nullptr;
    char errbuf[PCAP_ERRBUF_SIZE]{};

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        err = errbuf;
        return result;
    }

    for (pcap_if_t* d = alldevs; d != nullptr; d = d->next) {
        NetInterfaceInfo info;
        info.name = (d->name != nullptr) ? d->name : "";
        info.description = (d->description != nullptr && d->description[0] != '\0')
                               ? d->description
                               : info.name;
        if (!info.name.empty()) {
            result.push_back(std::move(info));
        }
    }

    pcap_freealldevs(alldevs);
    return result;
}

bool NetLink::open(const std::string& dev_name, std::string& err) {
    err.clear();
    close();

    if (dev_name.empty()) {
        err = "Empty network interface name";
        return false;
    }

    char errbuf[PCAP_ERRBUF_SIZE]{};

    handle_ = pcap_open_live(dev_name.c_str(), 65535, 1, 10, errbuf);
    if (handle_ == nullptr) {
        err = errbuf;
        return false;
    }

    char filter_expr[64]{};
    std::snprintf(filter_expr, sizeof(filter_expr), "ether proto 0x%04x",
                  static_cast<unsigned int>(L2P_ETHERTYPE));

    bpf_program fp{};
    if (pcap_compile(handle_, &fp, filter_expr, 1, PCAP_NETMASK_UNKNOWN) == -1) {
        err = pcap_geterr(handle_);
        close();
        return false;
    }

    if (pcap_setfilter(handle_, &fp) == -1) {
        err = pcap_geterr(handle_);
        pcap_freecode(&fp);
        close();
        return false;
    }

    pcap_freecode(&fp);
    return true;
}

void NetLink::close() {
    if (handle_ != nullptr) {
        pcap_close(handle_);
        handle_ = nullptr;
    }
}

bool NetLink::send_frame(const std::vector<uint8_t>& frame, std::string& err) {
    err.clear();

    if (handle_ == nullptr) {
        err = "Network interface is not open";
        return false;
    }
    if (frame.empty()) {
        err = "Cannot send empty frame";
        return false;
    }

    if (pcap_sendpacket(handle_, frame.data(), static_cast<int>(frame.size())) != 0) {
        err = pcap_geterr(handle_);
        return false;
    }

    return true;
}

int NetLink::poll_frame(const uint8_t*& out_data, size_t& out_len, std::string& err) {
    err.clear();
    out_data = nullptr;
    out_len = 0;

    if (handle_ == nullptr) {
        err = "Network interface is not open";
        return -1;
    }

    pcap_pkthdr* header = nullptr;
    const u_char* pkt_data = nullptr;

    const int res = pcap_next_ex(handle_, &header, &pkt_data);
    if (res == 1) {
        if (header == nullptr || pkt_data == nullptr) {
            err = "Invalid packet pointer returned by pcap_next_ex";
            return -1;
        }
        out_data = reinterpret_cast<const uint8_t*>(pkt_data);
        out_len = static_cast<size_t>(header->caplen);
        return 1;
    }

    if (res == 0) {
        return 0;
    }

    err = pcap_geterr(handle_);
    return -1;
}