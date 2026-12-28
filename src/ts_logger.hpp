#pragma once
#include <iostream>
#include <fstream>
#include <string>
#include <mutex>
#include <chrono>
#include <iomanip>
#include <sstream>

enum class LogLevel {
    DEBUG = 0,
    INFO = 1,
    WARN = 2,
    ERROR = 3
};

class TSLogger {
public:
    static TSLogger& instance() {
        static TSLogger logger;
        return logger;
    }

    void init(const std::string& filepath = "", LogLevel level = LogLevel::INFO) {
        std::lock_guard<std::mutex> lock(mutex_);
        log_level_ = level;
        if (!filepath.empty()) {
            file_stream_.open(filepath, std::ios::app);
        }
    }

    void set_level(LogLevel level) {
        std::lock_guard<std::mutex> lock(mutex_);
        log_level_ = level;
    }

    void log(LogLevel level, const std::string& message) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (level < log_level_) return;

        auto now = std::chrono::system_clock::now();
        auto in_time_t = std::chrono::system_clock::to_time_t(now);
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()) % 1000;

        std::stringstream ss;
        ss << "[" << std::put_time(std::localtime(&in_time_t), "%Y-%m-%d %H:%M:%S")
           << "." << std::setfill('0') << std::setw(3) << ms.count() << "] ";

        switch (level) {
            case LogLevel::DEBUG: ss << "[DEBUG] "; break;
            case LogLevel::INFO:  ss << "[INFO]  "; break;
            case LogLevel::WARN:  ss << "[WARN]  "; break;
            case LogLevel::ERROR: ss << "[ERROR] "; break;
        }

        ss << message << "\n";
        std::string log_str = ss.str();

        std::cout << log_str << std::flush;
        if (file_stream_.is_open()) {
            file_stream_ << log_str << std::flush;
        }
    }

private:
    TSLogger() : log_level_(LogLevel::INFO) {}
    ~TSLogger() {
        if (file_stream_.is_open()) {
            file_stream_.close();
        }
    }

    LogLevel log_level_;
    std::ofstream file_stream_;
    std::mutex mutex_;
};

#define TS_LOG_DEBUG(msg) { std::stringstream _ss; _ss << msg; TSLogger::instance().log(LogLevel::DEBUG, _ss.str()); }
#define TS_LOG_INFO(msg)  { std::stringstream _ss; _ss << msg; TSLogger::instance().log(LogLevel::INFO,  _ss.str()); }
#define TS_LOG_WARN(msg)  { std::stringstream _ss; _ss << msg; TSLogger::instance().log(LogLevel::WARN,  _ss.str()); }
#define TS_LOG_ERROR(msg) { std::stringstream _ss; _ss << msg; TSLogger::instance().log(LogLevel::ERROR, _ss.str()); }
