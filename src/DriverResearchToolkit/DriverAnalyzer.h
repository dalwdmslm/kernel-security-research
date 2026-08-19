#pragma once

#include <cstddef>
#include <filesystem>
#include <string>
#include <vector>

namespace research {

struct SectionSummary {
    std::string name;
    std::size_t virtualSize;
    std::size_t rawSize;
    double entropy;
    bool isExecutable;
    bool isWritable;
};

struct AnalysisResult {
    std::filesystem::path path;
    bool parsedPeHeaders = false;
    bool kernelDriverCandidate = false;
    std::size_t fileSize = 0;
    std::string machine;
    std::vector<SectionSummary> sections;
    std::vector<std::string> findings;
};

class DriverAnalyzer {
public:
    AnalysisResult Analyze(const std::filesystem::path& path) const;
};

} // namespace research
