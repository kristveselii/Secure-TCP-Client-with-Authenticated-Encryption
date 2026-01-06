#include <iostream>
#include <string>
#include <vector>
#include <sstream>
#include <algorithm>
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/aes.h>

#define AES_KEYLEN 32
#define NONCE_LEN 12
#define TAG_LEN 16
#define BUFFER_SIZE 1024

// Shared 32-byte AES-256 key
const unsigned char KEY[AES_KEYLEN] = {
    0xff,0xac,0xbb,0x8c,0x90,0x11,0x90,0x22,
    0xea,0xfe,0xcb,0x54,0x96,0x76,0x80,0x90,
    0xae,0xbc,0x6b,0xfc,0x0f,0xaa,0x37,0x98,
    0xbb,0x99,0x89,0x33,0x06,0xf4,0x9f,0xaf
};

// Helper: Convert hex string to unsigned byte vector
std::vector<unsigned char> fromHexString(const std::string& hex) {
    std::vector<unsigned char> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        unsigned int byte;
        std::stringstream ss;
        ss << std::hex << hex.substr(i, 2);
        ss >> byte;
        out.push_back(static_cast<unsigned char>(byte));
    }
    return out;
}

// Function to create and connect a socket
int createConnection(const std::string& host, int port) {
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        std::cerr << "Error creating socket" << std::endl;
        return -1;
    }

    // Resolve hostname
    struct hostent* server = gethostbyname(host.c_str());
    if (server == nullptr) {
        std::cerr << "Error: no such host" << std::endl;
        close(sockfd);
        return -1;
    }

    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    memcpy(&serv_addr.sin_addr.s_addr, server->h_addr, server->h_length);
    serv_addr.sin_port = htons(port);

    if (connect(sockfd, (struct sockaddr*)&serv_addr, sizeof(serv_addr)) < 0) {
        std::cerr << "Error connecting to server" << std::endl;
        close(sockfd);
        return -1;
    }

    return sockfd;
}

// Function to send data reliably
bool sendData(int sockfd, const std::string& data) {
    size_t total_sent = 0;
    size_t len = data.size();
    
    while (total_sent < len) {
        ssize_t sent = send(sockfd, data.c_str() + total_sent, len - total_sent, 0);
        if (sent < 0) {
            std::cerr << "Error sending data" << std::endl;
            return false;
        }
        total_sent += sent;
    }
    return true;
}

// AES-256-GCM decryption function
bool decryptAES256GCM(const std::vector<unsigned char>& ciphertext,
                      const std::vector<unsigned char>& nonce,
                      const std::vector<unsigned char>& tag,
                      std::vector<unsigned char>& plaintext) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return false;
    }

    // Initialize decryption
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // Set nonce length
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_LEN, nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // Set key and nonce
    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, KEY, nonce.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // Decrypt ciphertext
    plaintext.resize(ciphertext.size());
    int len;
    if (EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(), ciphertext.size()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }
    int plaintext_len = len;

    // Set expected tag value
    std::vector<unsigned char> tag_copy = tag;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, tag_copy.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    // Finalize decryption and verify tag
    int ret = EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &len);
    plaintext_len += len;
    plaintext.resize(plaintext_len);

    EVP_CIPHER_CTX_free(ctx);

    return (ret > 0);
}

// Test mode: Send PING, expect PONG
int testMode(const std::string& host, int port) {
    int sockfd = createConnection(host, port);
    if (sockfd < 0) {
        return 1;
    }

    // Send PING (no newline)
    if (!sendData(sockfd, "PING")) {
        close(sockfd);
        return 1;
    }

    // Receive response (PONG has no newline)
    char buffer[BUFFER_SIZE];
    ssize_t n = recv(sockfd, buffer, BUFFER_SIZE - 1, 0);
    std::string response;
    if (n > 0) {
        buffer[n] = '\0';
        response = std::string(buffer, n);
    }
    close(sockfd);

    if (response == "PONG") {
        std::cout << "connection successful" << std::endl;
        return 0;
    } else {
        std::cerr << "Error: expected PONG, got " << response << std::endl;
        return 1;
    }
}

// File mode: Request file and decrypt packets
int fileMode(const std::string& host, int port, const std::string& filename) {
    int sockfd = createConnection(host, port);
    if (sockfd < 0) {
        return 1;
    }

    // Send filename (no newline)
    if (!sendData(sockfd, filename)) {
        close(sockfd);
        return 1;
    }

    // Read first response - could be "FAIL" (no newline) or first encrypted packet (with newline)
    std::string firstResponse;
    char buffer[BUFFER_SIZE];
    ssize_t n = recv(sockfd, buffer, BUFFER_SIZE - 1, 0);
    if (n > 0) {
        buffer[n] = '\0';
        firstResponse = std::string(buffer, n);
    }
    
    // Check if it starts with "FAIL"
    if (firstResponse.substr(0, 4) == "FAIL") {
        std::cout << "failed to open: " << filename << std::endl;
        close(sockfd);
        return 0;
    }

    // Process packets: firstResponse contains first packet (or part of it)
    struct Packet {
        int order;
        std::vector<unsigned char> plaintext;
    };
    
    std::vector<Packet> packets;
    std::vector<std::string> lines;
    
    // Parse accumulated data into lines (separated by \n)
    std::string accumulated = firstResponse;
    
    // Keep reading until we have 5 complete lines
    while (lines.size() < 5) {
        // Find newlines in accumulated data
        size_t pos;
        while ((pos = accumulated.find('\n')) != std::string::npos) {
            std::string line = accumulated.substr(0, pos);
            accumulated = accumulated.substr(pos + 1);
            if (!line.empty()) {
                lines.push_back(line);
            }
            if (lines.size() >= 5) {
                break;
            }
        }
        
        // If we don't have 5 lines yet, read more data
        if (lines.size() < 5) {
            n = recv(sockfd, buffer, BUFFER_SIZE - 1, 0);
            if (n <= 0) {
                break;
            }
            buffer[n] = '\0';
            accumulated += std::string(buffer, n);
        }
    }

    close(sockfd);

    // Parse and decrypt all packets
    for (const std::string& line : lines) {
        // Parse: order - nonce - ciphertext - tag
        std::istringstream iss(line);
        std::string order_str, nonce_hex, ciphertext_hex, tag_hex;
        
        std::getline(iss, order_str, '-');
        std::getline(iss, nonce_hex, '-');
        std::getline(iss, ciphertext_hex, '-');
        std::getline(iss, tag_hex);

        // Trim whitespace
        auto trim = [](std::string& s) {
            s.erase(0, s.find_first_not_of(" \t\r\n"));
            s.erase(s.find_last_not_of(" \t\r\n") + 1);
        };
        trim(order_str);
        trim(nonce_hex);
        trim(ciphertext_hex);
        trim(tag_hex);

        int order = std::stoi(order_str);
        std::vector<unsigned char> nonce = fromHexString(nonce_hex);
        std::vector<unsigned char> ciphertext = fromHexString(ciphertext_hex);
        std::vector<unsigned char> tag = fromHexString(tag_hex);

        // Decrypt
        std::vector<unsigned char> plaintext;
        if (!decryptAES256GCM(ciphertext, nonce, tag, plaintext)) {
            std::cout << "integrity check failed (wrong key or corrupted/incomplete data)" << std::endl;
            return 0;
        }

        Packet pkt;
        pkt.order = order;
        pkt.plaintext = plaintext;
        packets.push_back(pkt);
    }

    // Sort by order
    std::sort(packets.begin(), packets.end(), [](const Packet& a, const Packet& b) {
        return a.order < b.order;
    });

    // Concatenate and print
    for (const auto& pkt : packets) {
        for (unsigned char c : pkt.plaintext) {
            std::cout << c;
        }
    }

    return 0;
}

int main(int argc, char* argv[]) {
    if (argc != 4) {
        std::cerr << "Usage: " << argv[0] << " <host> <port> <-test | filename>" << std::endl;
        return 1;
    }

    std::string host = argv[1];
    int port = std::stoi(argv[2]);
    std::string third_arg = argv[3];

    if (third_arg == "-test") {
        return testMode(host, port);
    } else {
        return fileMode(host, port, third_arg);
    }
}
