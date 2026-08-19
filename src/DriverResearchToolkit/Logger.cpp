#include "Logger.h"

#include <chrono>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace {

const char* ToString(research::LogLevel level) {
    switch (level) {
        case research::LogLevel::Info:
            return "INFO";
        case research::LogLevel::Warning:
            return "WARN";
        case research::LogLevel::Error:
            return "ERROR";
        default:
            return "UNKNOWN";
    }
}

std::string TimestampUtc() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    std::ostringstream output;
    output << std::put_time(&tm, "%Y-%m-%dT%H:%M:%SZ");
    return output.str();
}

} // namespace

namespace research {

Logger::Logger(std::filesystem::path outputPath) : outputPath_(std::move(outputPath)) {
    if (outputPath_.has_parent_path()) {
        std::filesystem::create_directories(outputPath_.parent_path());
    }
}

void Logger::Log(LogLevel level, const std::string& message) const {
    const std::string line = "[" + TimestampUtc() + "] [" + ToString(level) + "] " + message;

    std::cout << line << '\n';

    std::ofstream file(outputPath_, std::ios::app);
    if (file.is_open()) {
        file << line << '\n';
    }
}

} // namespace research
