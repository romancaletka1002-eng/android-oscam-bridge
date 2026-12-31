void CCcamClient::workerLoop() {
    auto lastKeepalive = std::chrono::steady_clock::now();

    while (running_.load()) {
        int socketFd = -1;
        BRIDGE_LOGI("CCcamClient: Connecting to %s:%u...", config_.host.c_str(), config_.port);

        if (!connectAndLogin(socketFd)) {
            if (callbacks_.onError) {
                callbacks_.onError("CCcam: Connection or authentication failed");
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(config_.reconnectIntervalMs));
            continue;
        }

        {
            std::lock_guard<std::mutex> lock(socketMutex_);
            activeSocketFd_ = socketFd;
            connected_ = true;
        }

        BRIDGE_LOGI("CCcamClient: Connected and authenticated with server %s:%u",
                    config_.host.c_str(), config_.port);

        if (callbacks_.onConnectionChanged) {
            callbacks_.onConnectionChanged(true);
        }
        if (callbacks_.onLoginSuccess) {
            callbacks_.onLoginSuccess(serverNodeId_, 8);
        }

        lastKeepalive = std::chrono::steady_clock::now();

        // Message receive loop
        while (running_.load() && connected_.load()) {
            uint8_t opcode = 0;
            std::vector<uint8_t> payload;
            if (!recvMsg(socketFd, opcode, payload)) {
                break;
            }

            // Opcode 0x01: MSG_CW_ECM response (Control Word payload)
            if (opcode == 0x01 && payload.size() >= 16) {
                // Check if payload is all zeros (ECM rejected / not found by server)
                bool isAllZero = true;
                for (size_t i = 0; i < 16; ++i) {
                    if (payload[i] != 0) {
                        isAllZero = false;
                        break;
                    }
                }
                if (isAllZero) {
                    BRIDGE_LOGD("CCcamClient: Received null CW from server (service not decoded or rejected)");
                    continue;
                }

                // DVB-CSA Checksum verification lambda:
                // cw[3] = (cw[0]+cw[1]+cw[2]) & 0xFF; cw[7] = (cw[4]+cw[5]+cw[6]) & 0xFF
                auto isDvbChecksumOk = [](const uint8_t* cw) -> bool {
                    return (cw[3] == static_cast<uint8_t>((cw[0] + cw[1] + cw[2]) & 0xFF)) &&
                           (cw[7] == static_cast<uint8_t>((cw[4] + cw[5] + cw[6]) & 0xFF));
                };

                // If server returned plain CWs that already satisfy DVB-CSA checksums,
                // we do not re-crypt with node ID.
                bool directValid = isDvbChecksumOk(payload.data()) && isDvbChecksumOk(payload.data() + 8);
                if (!directValid) {
                    // Try node ID decoding
                    uint8_t decodedCw[16];
                    std::memcpy(decodedCw, payload.data(), 16);
                    uint64_t nodeId64 = 0;
                    for (int i = 0; i < 8; ++i) {
                        nodeId64 = (nodeId64 << 8) | clientNodeId_[i];
                    }
                    ccCwCrypt(decodedCw, nodeId64, 0);

                    if (isDvbChecksumOk(decodedCw) || isDvbChecksumOk(decodedCw + 8)) {
                        std::memcpy(payload.data(), decodedCw, 16);
                    }
                }

                const uint8_t* evenCw = payload.data();
                const uint8_t* oddCw  = payload.data() + 8;

                if (callbacks_.onControlWord) {
                    callbacks_.onControlWord(0, 0, evenCw, 8); // Even CW
                    callbacks_.onControlWord(0, 1, oddCw, 8);  // Odd CW
                }
            } else if (opcode == 0x08 && payload.size() >= 8) { // MSG_SRV_DATA
                std::memcpy(serverNodeId_, payload.data(), 8);
            } else if (opcode == 0x06) { // MSG_KEEPALIVE
                // ACK keepalive
                sendMsg(socketFd, 0x06, nullptr, 0);
            }

            // Periodic client keepalive every 25 seconds (MSG_KEEPALIVE = 0x06) to maintain NAT mapping
            auto now = std::chrono::steady_clock::now();
            if (std::chrono::duration_cast<std::chrono::seconds>(now - lastKeepalive).count() >= 25) {
                sendMsg(socketFd, 0x06, nullptr, 0);
                lastKeepalive = now;
            }
        }

        // Clean up disconnected socket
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

bool CCcamClient::testConnection(
    const std::string& host,
    uint16_t port,
    const std::string& user,
    const std::string& password,
    const std::string& version,
    const std::string& build,
    int timeoutMs,
    std::string& outError
) {
    CCcamConfig cfg;
    cfg.host = host;
    cfg.port = port;
    cfg.user = user;
    cfg.password = password;
    cfg.version = version.empty() ? "2.3.0" : version;
    cfg.build = build.empty() ? "3367" : build;
    cfg.connectTimeoutSec = std::max(1, timeoutMs / 1000);

    CCcamCallbacks cbs;
    CCcamClient client(cfg, cbs);

    int socketFd = -1;
    bool ok = client.connectAndLogin(socketFd);
    if (socketFd >= 0) {
#ifdef _WIN32
        closesocket(socketFd);
#else
        close(socketFd);
#endif
    }

    if (!ok) {
        outError = "CCcam: Connection refused or authentication failed (check host, port, user, password and version)";
    }
    return ok;
}

} // namespace oscam::cccam
