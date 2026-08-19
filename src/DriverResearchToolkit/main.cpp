#include "DriverAnalyzer.h"
#include "Logger.h"

#include <chrono>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace {

void PrintUsage() {
    std::cout << "Usage: DriverResearchToolkit.exe <path-to-driver.sys>\n";
}

std::string FormatSection(const research::SectionSummary& section) {
    std::ostringstream output;
    output << "  - " << section.name
           << " | raw=" << section.rawSize
           << " bytes | entropy=" << std::fixed << std::setprecision(2) << section.entropy
           << " | X=" << (section.isExecutable ? "Y" : "N")
           << " | W=" << (section.isWritable ? "Y" : "N");
    return output.str();
}

} // namespace

int main(int argc, char** argv) {
    const std::filesystem::path logPath = std::filesystem::path("logs") / "analysis.log";
    research::Logger logger(logPath);

    if (argc < 2) {
        PrintUsage();
        logger.Log(research::LogLevel::Error, "No input path was supplied.");
        return 1;
    }

    const std::filesystem::path targetPath = argv[1];
    logger.Log(research::LogLevel::Info, "Starting static metadata analysis for " + targetPath.string());

    const auto start = std::chrono::steady_clock::now();
    research::DriverAnalyzer analyzer;
    const research::AnalysisResult result = analyzer.Analyze(targetPath);
    const auto end = std::chrono::steady_clock::now();

    std::cout << "\n=== Driver Analysis Summary ===\n";
    std::cout << "Path: " << result.path.string() << '\n';
    std::cout << "File size: " << result.fileSize << " bytes\n";
    std::cout << "PE headers parsed: " << (result.parsedPeHeaders ? "yes" : "no") << '\n';
    std::cout << "Architecture: " << (result.machine.empty() ? "n/a" : result.machine) << '\n';
    std::cout << "Kernel-driver candidate: " << (result.kernelDriverCandidate ? "yes" : "no") << "\n\n";

    std::cout << "Sections:\n";
    if (result.sections.empty()) {
        std::cout << "  (none parsed)\n";
    } else {
        for (const auto& section : result.sections) {
            std::cout << FormatSection(section) << '\n';
        }
    }

    std::cout << "\nFindings:\n";
    for (const auto& finding : result.findings) {
        std::cout << "  - " << finding << '\n';
    }

    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
    logger.Log(research::LogLevel::Info, "Analysis completed in " + std::to_string(elapsedMs) + " ms.");

    return 0;
}
