void NewcamdClient::workerLoop() {
    while (running_.load()) {
        int socketFd = -1;
        BRIDGE_LOGI("Newcamd: Connecting to %s:%u...", config_.host.c_str(), config_.port);

        if (!connectAndLogin(socketFd)) {
            if (socketFd >= 0) {
#ifdef _WIN32
                closesocket(socketFd);
#else
                close(socketFd);
#endif
            }
            if (callbacks_.onError) {
                callbacks_.onError("Connection or authentication failed");
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(config_.reconnectIntervalMs));
            continue;
        }

        {
            std::lock_guard<std::mutex> lock(socketMutex_);
            activeSocketFd_ = socketFd;
            connected_ = true;
        }

        if (callbacks_.onConnectionChanged) {
            callbacks_.onConnectionChanged(true);
        }

        // Receive loop
        auto lastKeepalive = std::chrono::steady_clock::now();
        while (running_.load() && connected_.load()) {
            uint8_t header[3];
            if (!readFull(socketFd, header, 3)) {
                BRIDGE_LOGW("Newcamd: Socket connection lost");
                break;
            }

            size_t payloadLen = (((size_t)header[0]) << 8) | header[1];
            if (payloadLen == 0 || payloadLen > 1024) {
                BRIDGE_LOGW("Newcamd: Malformed packet length %zu", payloadLen);
                break;
            }

            std::vector<uint8_t> payload(payloadLen - 1);
            if (!readFull(socketFd, payload.data(), payload.size())) {
                break;
            }

            // Decrypt payload
            for (size_t offset = 0; offset + 8 <= payload.size(); offset += 8) {
                des3Crypt(&payload[offset], &payload[offset], sessionKey_, true);
            }

            uint8_t opcode = header[2];
            if ((opcode == 0x80 || opcode == 0x81) && payload.size() >= 16) {
                // Control Word received!
                // 16 bytes: 8 bytes Even CW, 8 bytes Odd CW
                const uint8_t* evenCw = payload.data();
                const uint8_t* oddCw = payload.data() + 8;

                if (callbacks_.onControlWord) {
                    callbacks_.onControlWord(0, 0, evenCw, 8); // Even
                    callbacks_.onControlWord(0, 1, oddCw, 8);  // Odd
                }
            }

            // Keepalive every 25 seconds to maintain router NAT state
            auto now = std::chrono::steady_clock::now();
            if (std::chrono::duration_cast<std::chrono::seconds>(now - lastKeepalive).count() >= 25) {
                uint8_t ping[3] = { 0x00, 0x01, 0x00 };
                writeFull(socketFd, ping, 3);
                lastKeepalive = now;
            }
        }

        // Disconnected
        {
            std::lock_guard<std::mutex> lock(socketMutex_);
            if (activeSocketFd_ >= 0) {
#ifdef _WIN32
                closesocket(activeSocketFd_);
#else
                close(activeSocketFd_);
#endif
                activeSocketFd_ = -1;
            }
            connected_ = false;
        }

        if (callbacks_.onConnectionChanged) {
            callbacks_.onConnectionChanged(false);
        }

        if (running_.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(config_.reconnectIntervalMs));
        }
    }
}
