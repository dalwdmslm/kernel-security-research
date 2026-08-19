#pragma once

#include <filesystem>
#include <string>

namespace research {

enum class LogLevel {
    Info,
    Warning,
    Error
};

class Logger {
public:
    explicit Logger(std::filesystem::path outputPath);
    void Log(LogLevel level, const std::string& message) const;

private:
    std::filesystem::path outputPath_;
};

} // namespace research
