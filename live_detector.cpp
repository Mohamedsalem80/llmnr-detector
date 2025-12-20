// For Windows, winsock2.h must be included before windows.h and pcap.h
#ifdef _WIN32
    #define WIN32_LEAN_AND_MEAN
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <windows.h>
    #include <process.h>
#endif

#include <pcap.h>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iostream>
#include <atomic>
#ifndef _WIN32
    #include <thread>
#endif
#include <string>
#include <sstream>
#include <fstream>
#include <vector>
#include <map>
#include <cmath>
#include <algorithm>

#ifdef _WIN32
    // MinGW may not have inet_ntop in older versions
    #ifndef HAVE_INET_NTOP
    inline const char* inet_ntop_compat(int af, const void* src, char* dst, socklen_t size) {
        if (af == AF_INET) {
            struct in_addr* addr = (struct in_addr*)src;
            char* result = inet_ntoa(*addr);
            if (result) {
                strncpy(dst, result, size - 1);
                dst[size - 1] = '\0';
                return dst;
            }
        }
        return nullptr;
    }
    #define inet_ntop inet_ntop_compat
    #endif
#else
    #include <arpa/inet.h>
    #include <netinet/in.h>
    #include <netinet/ip.h>
    #include <netinet/udp.h>
    #include <sys/socket.h>
    #include <unistd.h>
#endif

#include "json.hpp"

using json = nlohmann::json;

// ===========================
// Console Colors (Cross-platform)
// ===========================
#ifdef _WIN32
enum KeyCategory {
    White = 15,
    Yellow = 14,
    Green = 10,
    Cyan = 11,
    Red = 12,
    Magenta = 13,
    Blue = 9,
    Gray = 8
};

void setColor(int color) {
    HANDLE hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
    SetConsoleTextAttribute(hConsole, color);
}
#else
// ANSI escape codes for Linux/macOS
enum KeyCategory {
    White = 0,
    Yellow = 1,
    Green = 2,
    Cyan = 3,
    Red = 4,
    Magenta = 5,
    Blue = 6,
    Gray = 7
};

void setColor(int color) {
    const char* codes[] = {
        "\033[0m",       // White (reset)
        "\033[33m",      // Yellow
        "\033[32m",      // Green
        "\033[36m",      // Cyan
        "\033[31m",      // Red
        "\033[35m",      // Magenta
        "\033[34m",      // Blue
        "\033[90m"       // Gray
    };
    if (color >= 0 && color < 8) {
        std::cout << codes[color];
    }
}
#endif

std::atomic<bool> keep_sniffing(true);

std::string get_current_timestamp() {
    time_t now = time(0);
    char buffer[80];
    struct tm timeinfo;
#ifdef _WIN32
    localtime_s(&timeinfo, &now);
#else
    localtime_r(&now, &timeinfo);
#endif
    strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", &timeinfo);
    return std::string(buffer);
}

// ===========================
// OneHot Encoder for LLMNR
// ===========================
class OneHotEncoder {
private:
    std::map<std::string, std::vector<std::string>> vocabulary;
    std::map<std::string, std::map<std::string, int>> category_to_index;
    int total_features;

public:
    OneHotEncoder() : total_features(0) {}
    
    bool load(const std::string& vocab_json_path) {
        std::ifstream f(vocab_json_path);
        if (!f.is_open()) {
            std::cerr << "Cannot open vocabulary file: " << vocab_json_path << std::endl;
            return false;
        }
        
        try {
            json vocab_data = json::parse(f);
            total_features = 0;
            
            for (auto& [col, categories] : vocab_data.items()) {
                vocabulary[col] = categories.get<std::vector<std::string>>();
                for (size_t i = 0; i < vocabulary[col].size(); i++) {
                    category_to_index[col][vocabulary[col][i]] = i;
                }
                total_features += vocabulary[col].size();
            }
            return true;
        } catch (const std::exception& e) {
            std::cerr << "Error parsing vocabulary: " << e.what() << std::endl;
            return false;
        }
    }
    
    std::vector<float> encode(const std::string& protocol, const std::string& info) {
        std::vector<float> encoded(total_features, 0.0f);
        int offset = 0;
        
        if (vocabulary.count("_ws.col.Protocol")) {
            auto& cats = vocabulary["_ws.col.Protocol"];
            auto& idx_map = category_to_index["_ws.col.Protocol"];
            if (idx_map.count(protocol)) {
                encoded[offset + idx_map[protocol]] = 1.0f;
            }
            offset += cats.size();
        }
        
        if (vocabulary.count("_ws.col.Info")) {
            auto& cats = vocabulary["_ws.col.Info"];
            auto& idx_map = category_to_index["_ws.col.Info"];
            if (idx_map.count(info)) {
                encoded[offset + idx_map[info]] = 1.0f;
            }
            offset += cats.size();
        }
        
        return encoded;
    }
    
    int get_feature_count() const { return total_features; }
    bool is_loaded() const { return total_features > 0; }
};

// ===========================
// LSTM Model for Attack Detection
// ===========================
float sigmoid(float x) { return 1.0f / (1.0f + std::exp(-x)); }
float tanh_act(float x) { return std::tanh(x); }
float relu(float x) { return std::max(0.0f, x); }

std::vector<float> matmul(const std::vector<float>& input, 
                          const std::vector<std::vector<float>>& weights) {
    int cols = weights[0].size();
    std::vector<float> output(cols, 0.0f);
    for (int j = 0; j < cols; j++) {
        for (size_t i = 0; i < input.size() && i < weights.size(); i++) {
            output[j] += input[i] * weights[i][j];
        }
    }
    return output;
}

struct LSTMState {
    std::vector<float> h, c;
    LSTMState(int units) : h(units, 0.0f), c(units, 0.0f) {}
};

class LSTMModel {
private:
    int lstm_units, input_size;
    std::vector<std::vector<float>> lstm_W_i, lstm_W_h, dense1_W, dense2_W;
    std::vector<float> lstm_bias, dense1_bias, dense2_bias;
    bool loaded;

public:
    LSTMModel() : lstm_units(0), input_size(0), loaded(false) {}
    
    bool load(const std::string& weights_path) {
        std::ifstream f(weights_path);
        if (!f.is_open()) {
            std::cerr << "Cannot open weights file: " << weights_path << std::endl;
            return false;
        }
        
        try {
            json weights_data = json::parse(f);
            
            auto lstm_weights = weights_data["lstm"]["weights"];
            lstm_W_i = lstm_weights[0].get<std::vector<std::vector<float>>>();
            lstm_W_h = lstm_weights[1].get<std::vector<std::vector<float>>>();
            lstm_bias = lstm_weights[2].get<std::vector<float>>();
            
            lstm_units = lstm_bias.size() / 4;
            input_size = lstm_W_i.size();
            
            auto d1 = weights_data["dense"]["weights"];
            dense1_W = d1[0].get<std::vector<std::vector<float>>>();
            dense1_bias = d1[1].get<std::vector<float>>();
            
            auto d2 = weights_data["dense_1"]["weights"];
            dense2_W = d2[0].get<std::vector<std::vector<float>>>();
            dense2_bias = d2[1].get<std::vector<float>>();
            
            loaded = true;
            return true;
        } catch (const std::exception& e) {
            std::cerr << "Error loading model: " << e.what() << std::endl;
            return false;
        }
    }
    
    float predict(const std::vector<float>& input) {
        if (!loaded) return 0.5f;
        
        LSTMState state(lstm_units);
        std::vector<float> gates(lstm_units * 4, 0.0f);
        
        for (int i = 0; i < lstm_units * 4; i++) {
            float sum = lstm_bias[i];
            for (size_t j = 0; j < input.size() && j < lstm_W_i.size(); j++) {
                sum += input[j] * lstm_W_i[j][i];
            }
            for (int j = 0; j < lstm_units; j++) {
                sum += state.h[j] * lstm_W_h[j][i];
            }
            gates[i] = sum;
        }
        
        for (int i = 0; i < lstm_units; i++) {
            float i_gate = sigmoid(gates[i]);
            float f_gate = sigmoid(gates[lstm_units + i]);
            float g_gate = tanh_act(gates[2*lstm_units + i]);
            float o_gate = sigmoid(gates[3*lstm_units + i]);
            state.c[i] = f_gate * state.c[i] + i_gate * g_gate;
            state.h[i] = o_gate * tanh_act(state.c[i]);
        }
        
        // Dense 1
        std::vector<float> d1_out = matmul(state.h, dense1_W);
        for (size_t i = 0; i < d1_out.size(); i++) {
            d1_out[i] = relu(d1_out[i] + dense1_bias[i]);
        }
        
        // Dense 2 (output)
        std::vector<float> output = matmul(d1_out, dense2_W);
        return sigmoid(output[0] + dense2_bias[0]);
    }
    
    bool is_loaded() const { return loaded; }
    int get_input_size() const { return input_size; }
};

// ===========================
// Global Model & Encoder
// ===========================
OneHotEncoder g_encoder;
LSTMModel g_model;
FILE* g_attack_log = nullptr;
int g_total_packets = 0;
int g_attack_packets = 0;
int g_clean_packets = 0;

// ===========================
// LLMNR Packet Parser
// ===========================
struct LLMNRInfo {
    std::string protocol;
    std::string info;
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    bool is_llmnr;
};

LLMNRInfo parse_packet(const u_char* packet, size_t len) {
    LLMNRInfo result;
    result.is_llmnr = false;
    result.protocol = "Unknown";
    result.src_port = 0;
    result.dst_port = 0;
    
    const size_t eth_len = 14;
    const size_t ip_len = 20;
    
    if (len < eth_len + ip_len) return result;
    
    const u_char* ip_hdr = packet + eth_len;
    uint8_t ip_protocol = ip_hdr[9];
    
    // Parse IPs
    struct in_addr src_ip, dst_ip;
    memcpy(&src_ip, ip_hdr + 12, 4);
    memcpy(&dst_ip, ip_hdr + 16, 4);
    char src_str[INET_ADDRSTRLEN], dst_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &src_ip, src_str, sizeof(src_str));
    inet_ntop(AF_INET, &dst_ip, dst_str, sizeof(dst_str));
    result.src_ip = src_str;
    result.dst_ip = dst_str;
    
    // Mark as valid packet
    result.is_llmnr = true;
    
    std::stringstream ss;
    
    if (ip_protocol == IPPROTO_UDP) {
        const size_t udp_len = 8;
        if (len < eth_len + ip_len + udp_len) return result;
        
        const u_char* udp_hdr = ip_hdr + ip_len;
        result.src_port = ntohs(*(uint16_t*)(udp_hdr));
        result.dst_port = ntohs(*(uint16_t*)(udp_hdr + 2));
        
        // Determine protocol based on port
        if (result.src_port == 5355 || result.dst_port == 5355) {
            result.protocol = "LLMNR";
            
            // Parse LLMNR/DNS header if enough data
            if (len >= eth_len + ip_len + udp_len + 12) {
                const u_char* dns_hdr = udp_hdr + udp_len;
                uint16_t txid = ntohs(*(uint16_t*)(dns_hdr));
                uint16_t flags = ntohs(*(uint16_t*)(dns_hdr + 2));
                uint16_t questions = ntohs(*(uint16_t*)(dns_hdr + 4));
                uint16_t answers = ntohs(*(uint16_t*)(dns_hdr + 6));
                bool is_response = (flags & 0x8000) != 0;
                
                if (is_response) {
                    ss << "Standard query response 0x" << std::hex << txid << std::dec;
                    if (answers > 0) ss << " " << answers << " answers";
                } else {
                    ss << "Standard query 0x" << std::hex << txid << std::dec;
                    
                    // Try to parse query name
                    if (questions > 0 && len > eth_len + ip_len + udp_len + 12) {
                        const u_char* qname = dns_hdr + 12;
                        std::string name;
                        size_t pos = 0;
                        while (pos < 255 && (eth_len + ip_len + udp_len + 12 + pos) < len) {
                            uint8_t label_len = qname[pos];
                            if (label_len == 0) break;
                            if (!name.empty()) name += ".";
                            pos++;
                            for (int i = 0; i < label_len && (eth_len + ip_len + udp_len + 12 + pos + i) < len; i++) {
                                name += (char)qname[pos + i];
                            }
                            pos += label_len;
                        }
                        if (!name.empty()) ss << " " << name;
                    }
                }
            }
        } else if (result.src_port == 53 || result.dst_port == 53) {
            result.protocol = "DNS";
            ss << "DNS query/response";
        } else if (result.src_port == 137 || result.dst_port == 137) {
            result.protocol = "NBNS";
            ss << "NetBIOS Name Service";
        } else if (result.src_port == 138 || result.dst_port == 138) {
            result.protocol = "NBDS";
            ss << "NetBIOS Datagram Service";
        } else {
            result.protocol = "UDP";
            ss << "UDP packet, len=" << (len - eth_len - ip_len - udp_len);
        }
    } else if (ip_protocol == IPPROTO_TCP) {
        const size_t tcp_hdr_min = 20;
        if (len < eth_len + ip_len + tcp_hdr_min) return result;
        
        const u_char* tcp_hdr = ip_hdr + ip_len;
        result.src_port = ntohs(*(uint16_t*)(tcp_hdr));
        result.dst_port = ntohs(*(uint16_t*)(tcp_hdr + 2));
        uint32_t seq = ntohl(*(uint32_t*)(tcp_hdr + 4));
        uint8_t flags = tcp_hdr[13];
        
        // Determine protocol based on port
        if (result.src_port == 445 || result.dst_port == 445) {
            result.protocol = "SMB";
            ss << "SMB/CIFS traffic";
        } else if (result.src_port == 139 || result.dst_port == 139) {
            result.protocol = "NBSS";
            ss << "NetBIOS Session Service";
        } else if (result.src_port == 80 || result.dst_port == 80) {
            result.protocol = "HTTP";
            ss << "HTTP traffic";
        } else if (result.src_port == 443 || result.dst_port == 443) {
            result.protocol = "HTTPS";
            ss << "HTTPS/TLS traffic";
        } else {
            result.protocol = "TCP";
            ss << "TCP [";
            if (flags & 0x02) ss << "SYN ";
            if (flags & 0x10) ss << "ACK ";
            if (flags & 0x01) ss << "FIN ";
            if (flags & 0x04) ss << "RST ";
            if (flags & 0x08) ss << "PSH ";
            ss << "] Seq=" << seq;
        }
    } else if (ip_protocol == IPPROTO_ICMP) {
        result.protocol = "ICMP";
        if (len >= eth_len + ip_len + 2) {
            uint8_t icmp_type = *(ip_hdr + ip_len);
            uint8_t icmp_code = *(ip_hdr + ip_len + 1);
            if (icmp_type == 8) ss << "Echo (ping) request";
            else if (icmp_type == 0) ss << "Echo (ping) reply";
            else ss << "Type=" << (int)icmp_type << " Code=" << (int)icmp_code;
        }
    } else {
        result.protocol = "IP";
        ss << "IP Protocol " << (int)ip_protocol;
    }
    
    result.info = ss.str();
    return result;
}

// ===========================
// Attack Detection Handler
// ===========================
void llmnr_detection_handler(u_char* user, const struct pcap_pkthdr* header, const u_char* packet) {
    LLMNRInfo info = parse_packet(packet, header->caplen);
    
    if (!info.is_llmnr) return;
    
    g_total_packets++;
    
    // Encode and predict
    auto features = g_encoder.encode(info.protocol, info.info);
    float prob = g_model.predict(features);
    bool is_attack = prob >= 0.8f;
    
    if (is_attack) {
        g_attack_packets++;
        setColor(Red);
        std::cout << "\n[!] ATTACK DETECTED!" << std::endl;
        setColor(Yellow);
        std::cout << "    Time: " << get_current_timestamp() << std::endl;
        std::cout << "    Source: " << info.src_ip << ":" << info.src_port << std::endl;
        std::cout << "    Dest: " << info.dst_ip << ":" << info.dst_port << std::endl;
        std::cout << "    Protocol: " << info.protocol << std::endl;
        std::cout << "    Info: " << info.info << std::endl;
        setColor(Red);
        std::cout << "    Confidence: " << (prob * 100) << "%" << std::endl;
        setColor(White);
        
        // Log to file
        if (g_attack_log) {
            fprintf(g_attack_log, "[%s] ATTACK - Src: %s:%d -> Dst: %s:%d - %s (%.2f%%)\n",
                    get_current_timestamp().c_str(),
                    info.src_ip.c_str(), info.src_port,
                    info.dst_ip.c_str(), info.dst_port,
                    info.info.c_str(), prob * 100);
            fflush(g_attack_log);
        }
    } else {
        g_clean_packets++;
        setColor(Green);
        std::cout << "\r[" << get_current_timestamp() << "] Clean: " << g_clean_packets 
                  << " | Attacks: " << g_attack_packets 
                  << " | Total: " << g_total_packets << std::flush;
        setColor(White);
        
        // Log clean packets to file
        if (g_attack_log) {
            fprintf(g_attack_log, "[%s] CLEAN - Src: %s:%d -> Dst: %s:%d - %s (%.2f%%)\n",
                    get_current_timestamp().c_str(),
                    info.src_ip.c_str(), info.src_port,
                    info.dst_ip.c_str(), info.dst_port,
                    info.info.c_str(), prob * 100);
            fflush(g_attack_log);
        }
    }
}

// Global pcap handle for breaking the loop
pcap_t* g_pcap_handle = nullptr;

// Cross-platform thread wrapper
#ifdef _WIN32
    HANDLE g_input_thread = NULL;
    unsigned __stdcall user_input_thread_func(void* arg) {
        std::string input;
        while (keep_sniffing) {
            std::getline(std::cin, input);
            if (input == "0") {
                keep_sniffing = false;
                if (g_pcap_handle) {
                    pcap_breakloop(g_pcap_handle);
                }
                break;
            }
        }
        return 0;
    }
    void start_input_thread() {
        g_input_thread = (HANDLE)_beginthreadex(NULL, 0, user_input_thread_func, NULL, 0, NULL);
    }
    void join_input_thread() {
        if (g_input_thread) {
            WaitForSingleObject(g_input_thread, INFINITE);
            CloseHandle(g_input_thread);
            g_input_thread = NULL;
        }
    }
#else
    #include <thread>
    std::thread* g_input_thread = nullptr;
    void user_input() {
        std::string input;
        while (keep_sniffing) {
            std::getline(std::cin, input);
            if (input == "0") {
                keep_sniffing = false;
                if (g_pcap_handle) {
                    pcap_breakloop(g_pcap_handle);
                }
                break;
            }
        }
    }
    void start_input_thread() {
        g_input_thread = new std::thread(user_input);
    }
    void join_input_thread() {
        if (g_input_thread) {
            g_input_thread->join();
            delete g_input_thread;
            g_input_thread = nullptr;
        }
    }
#endif

// ===========================
// LLMNR Attack Detection Mode
// ===========================
void start_llmnr_detection() {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t* interfaces, * temp;
    pcap_t* handle;
    char* devname = nullptr;
    
    // Load model and encoder
    setColor(Cyan);
    std::cout << "Loading LLMNR Attack Detection Model..." << std::endl;
    setColor(White);
    
    if (!g_encoder.load("encoder_vocabulary.json")) {
        setColor(Red);
        std::cerr << "Failed to load encoder vocabulary!" << std::endl;
        std::cerr << "Make sure 'encoder_vocabulary.json' is in the current directory." << std::endl;
        setColor(White);
        return;
    }
    std::cout << "  Encoder loaded: " << g_encoder.get_feature_count() << " features" << std::endl;
    
    if (!g_model.load("llmnr_lstm_model_weights.json")) {
        setColor(Red);
        std::cerr << "Failed to load model weights!" << std::endl;
        std::cerr << "Make sure 'llmnr_lstm_model_weights.json' is in the current directory." << std::endl;
        setColor(White);
        return;
    }
    std::cout << "  Model loaded: " << g_model.get_input_size() << " input features" << std::endl;
    
    // Verify sizes match
    if (g_encoder.get_feature_count() != g_model.get_input_size()) {
        setColor(Red);
        std::cerr << "ERROR: Feature count mismatch!" << std::endl;
        std::cerr << "  Encoder: " << g_encoder.get_feature_count() << std::endl;
        std::cerr << "  Model expects: " << g_model.get_input_size() << std::endl;
        setColor(White);
        return;
    }
    
    setColor(Green);
    std::cout << "Model loaded successfully!" << std::endl;
    setColor(White);
    
    // Find interfaces
    if (pcap_findalldevs(&interfaces, errbuf) == -1) {
        std::cerr << "Error finding devices: " << errbuf << std::endl;
        return;
    }
    
    setColor(Green);
    std::cout << "\nAvailable devices:\n";
    int count = 1;
    for (temp = interfaces; temp != nullptr; temp = temp->next) {
        std::cout << count++ << ". " << temp->name;
        if (temp->description) {
            std::cout << " (" << temp->description << ")";
        }
        std::cout << std::endl;
    }
    setColor(White);
    
    int choice_interface;
    std::cout << "\nSelect an interface (1-" << count - 1 << "): ";
    std::cin >> choice_interface;
    std::cin.ignore();
    
    if (choice_interface < 1 || choice_interface >= count) {
        std::cerr << "Invalid choice." << std::endl;
        pcap_freealldevs(interfaces);
        return;
    }
    
    temp = interfaces;
    for (int i = 1; i < choice_interface; i++) {
        temp = temp->next;
    }
    devname = temp->name;
    
    setColor(Green);
    std::cout << "Using device: " << devname << std::endl;
    setColor(White);
    
    handle = pcap_open_live(devname, BUFSIZ, 1, 1000, errbuf);
    if (handle == nullptr) {
        std::cerr << "Couldn't open device " << devname << ": " << errbuf << std::endl;
        pcap_freealldevs(interfaces);
        return;
    }
    
    // Open attack log
#ifdef _WIN32
    errno_t err = fopen_s(&g_attack_log, "llmnr_attacks.log", "a");
    if (err != 0 || g_attack_log == nullptr) {
#else
    g_attack_log = fopen("llmnr_attacks.log", "a");
    if (g_attack_log == nullptr) {
#endif
        std::cerr << "Warning: Unable to create attack log file." << std::endl;
    }
    
    // Reset counters and state
    g_total_packets = 0;
    g_attack_packets = 0;
    g_clean_packets = 0;
    keep_sniffing = true;
    g_pcap_handle = handle;
    
    start_input_thread();
    
    setColor(Cyan);
    std::cout << "\n============================================================" << std::endl;
    std::cout << "          LLMNR Attack Detection Active (All Packets)" << std::endl;
    std::cout << "============================================================" << std::endl;
    setColor(Yellow);
    std::cout << "Monitoring all packets for LLMNR poisoning attacks..." << std::endl;
    std::cout << "Enter '0' to stop detection.\n" << std::endl;
    setColor(White);
    
    while (keep_sniffing) {
        int ret = pcap_dispatch(handle, 10, llmnr_detection_handler, nullptr);
        if (ret == PCAP_ERROR_BREAK) {
            break;
        }
    }
    
    g_pcap_handle = nullptr;
    
    // Cleanup
    pcap_close(handle);
    pcap_freealldevs(interfaces);
    
    if (g_attack_log) {
        fclose(g_attack_log);
        g_attack_log = nullptr;
    }
    
    join_input_thread();
    
    // Print summary
    setColor(Cyan);
    std::cout << "\n\n============================================================" << std::endl;
    std::cout << "                    Detection Summary" << std::endl;
    std::cout << "============================================================" << std::endl;
    setColor(White);
    std::cout << "Total LLMNR packets: " << g_total_packets << std::endl;
    setColor(Green);
    std::cout << "Clean packets:       " << g_clean_packets << std::endl;
    setColor(Red);
    std::cout << "Attack packets:      " << g_attack_packets << std::endl;
    setColor(White);
    if (g_total_packets > 0) {
        std::cout << "Attack ratio:        " << (100.0 * g_attack_packets / g_total_packets) << "%" << std::endl;
    }
    std::cout << "============================================================\n" << std::endl;
}

// ===========================
// Original Packet Handlers
// ===========================
void packet_handler(u_char* user, const struct pcap_pkthdr* header, const u_char* packet) {
    FILE* logfile = (FILE*)user;
    fprintf(logfile, "[%s] Captured Packet Length: %d bytes\n", get_current_timestamp().c_str(), header->caplen);
    fprintf(logfile, "[%s] Actual Packet Length: %d bytes\n", get_current_timestamp().c_str(), header->len);
    for (unsigned int i = 0; i < header->caplen; i++) {
        fprintf(logfile, "%02x ", packet[i]);
        if ((i + 1) % 16 == 0) fprintf(logfile, "\n");
    }
    fprintf(logfile, "\n\n");
}

void start_packet_sniffing() {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t* interfaces, * temp;
    pcap_t* handle;
    char* devname = nullptr;

    if (pcap_findalldevs(&interfaces, errbuf) == -1) {
        std::cerr << "Error finding devices: " << errbuf << std::endl;
        return;
    }
    setColor(Green);
    std::cout << "Available devices:\n";
    int count = 1;
    for (temp = interfaces; temp != nullptr; temp = temp->next) {
        std::cout << count++ << ". " << temp->name;
        if (temp->description) std::cout << " (" << temp->description << ")";
        std::cout << std::endl;
    }
    setColor(White);
    int choice_interface;
    std::cout << "\nSelect an interface (1-" << count - 1 << "): ";
    std::cin >> choice_interface;
    std::cin.ignore();

    if (choice_interface < 1 || choice_interface >= count) {
        std::cerr << "Invalid choice." << std::endl;
        pcap_freealldevs(interfaces);
        return;
    }

    temp = interfaces;
    for (int i = 1; i < choice_interface; i++) temp = temp->next;
    devname = temp->name;

    setColor(Green);
    std::cout << "Using device: " << devname << std::endl;
    setColor(White);

    handle = pcap_open_live(devname, BUFSIZ, 1, 1000, errbuf);
    if (handle == nullptr) {
        std::cerr << "Couldn't open device " << devname << ": " << errbuf << std::endl;
        pcap_freealldevs(interfaces);
        return;
    }

    FILE* logfile;
#ifdef _WIN32
    errno_t err = fopen_s(&logfile, "packet_log.txt", "w");
    if (err != 0 || logfile == nullptr) {
#else
    logfile = fopen("packet_log.txt", "w");
    if (logfile == nullptr) {
#endif
        std::cerr << "Unable to create log file." << std::endl;
        pcap_close(handle);
        pcap_freealldevs(interfaces);
        return;
    }

    keep_sniffing = true;
    g_pcap_handle = handle;
    start_input_thread();
    std::cout << "Sniffing packets... Enter '0' to stop logging." << std::endl;

    while (keep_sniffing) {
        int ret = pcap_loop(handle, 1, packet_handler, (u_char*)logfile);
        if (ret == PCAP_ERROR_BREAK) {
            break;
        }
    }

    g_pcap_handle = nullptr;
    pcap_close(handle);
    pcap_freealldevs(interfaces);
    fclose(logfile);
    join_input_thread();
    setColor(Gray);
    std::cout << "Logging stopped." << std::endl;
    setColor(White);
}

// ===========================
// Main Menu
// ===========================
int main() {
#ifdef _WIN32
    SetConsoleTitleA("LLMNR Attack Detector - Malmare");
#endif
    int choice_main;

    const char skull[16][60] = {
        "                 _________-----_____",
        "       _____------           __      ----_",
        "___----             ___------              \\",
        "   ----________        ----                 \\",
        "               -----__    |             _____)",
        "                    __-                /     \\",
        "        _______-----    ___--          \\    /)\\",
        "  ------_______      ---____            \\__/  /",
        "               -----__    \\ --    _          /\\",
        "                      --__--__     \\_____/   \\_/\\",
        "                              ----|   /          |",
        "                                  |  |___________|",
        "                                  |  | ((_(_)| )_)",
        "                                  |  \\_((_(_)|/(_)",
        "                                  \\             (",
        "                                   \\_____________)",
    };
    
    setColor(Blue);
    std::cout << "============================================================\n";
    std::cout << "              Welcome to LLMNR Attack Detector\n";
    std::cout << "============================================================\n";
    setColor(Red);
    for (int i = 0; i < 16; i++) {
        std::cout << skull[i] << std::endl;
    }

userStart:
    setColor(Blue);
    std::cout << "____________________________________________________________\n\n";
    setColor(Red);
    std::cout << "\t1. LLMNR Attack Detection (AI-Powered)\n";
    setColor(Magenta);
    std::cout << "\t2. Packet Sniffing & Logging\n";
    setColor(Cyan);
    std::cout << "\t3. Exit\n";
    setColor(Blue);
    std::cout << "____________________________________________________________\n\n";

userChoise:
    setColor(Gray);
    std::cout << "Enter your choice: ";
    setColor(White);
    std::cin >> choice_main;

    switch (choice_main) {
    case 1:
        setColor(Red);
        std::cout << "\n============================================================\n";
        std::cout << "          -=|LLMNR Attack Detection (LSTM Model)|=-\n";
        std::cout << "============================================================\n\n";
        setColor(White);
        keep_sniffing = true;
        start_llmnr_detection();
        goto userStart;
        break;
    case 2:
        setColor(Magenta);
        std::cout << "\n============================================================\n";
        std::cout << "             -=|Packet Sniffing & Logging|=-\n";
        std::cout << "============================================================\n\n";
        setColor(White);
        keep_sniffing = true;
        start_packet_sniffing();
        goto userStart;
        break;
    case 3:
        setColor(Red);
        std::cout << "Exiting program.\n";
        setColor(White);
        return 0;
    default:
        setColor(Red);
        std::cout << "Invalid choice. Please choose a valid choice [1 - 3]\n";
        setColor(White);
        goto userChoise;
    }

    return 0;
}
