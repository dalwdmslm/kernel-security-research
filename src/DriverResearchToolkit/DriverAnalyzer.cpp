#include "DriverAnalyzer.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iterator>
#include <map>

namespace {

constexpr std::uint16_t kDosMagic = 0x5A4D;
constexpr std::uint32_t kPeSignature = 0x00004550;
constexpr std::uint16_t kSubsystemNative = 1;
constexpr std::uint32_t kSectionExecutable = 0x20000000;
constexpr std::uint32_t kSectionWritable = 0x80000000;
constexpr std::size_t kSectionHeaderSize = 40;

template <typename T>
bool ReadValue(const std::vector<std::uint8_t>& bytes, std::size_t offset, T& value) {
    if (offset + sizeof(T) > bytes.size()) {
        return false;
    }
    std::memcpy(&value, bytes.data() + offset, sizeof(T));
    return true;
}

std::string TrimSectionName(const std::array<char, 8>& rawName) {
    std::string name(rawName.data(), rawName.size());
    const auto pos = name.find('\0');
    if (pos != std::string::npos) {
        name.resize(pos);
    }
    return name;
}

double Entropy(const std::vector<std::uint8_t>& bytes, std::size_t begin, std::size_t length) {
    if (length == 0 || begin + length > bytes.size()) {
        return 0.0;
    }

    std::array<std::size_t, 256> counts{};
    for (std::size_t i = begin; i < begin + length; ++i) {
        counts[bytes[i]]++;
    }

    double entropy = 0.0;
    for (std::size_t count : counts) {
        if (count == 0) {
            continue;
        }
        const double p = static_cast<double>(count) / static_cast<double>(length);
        entropy -= p * std::log2(p);
    }

    return entropy;
}

std::string MachineToString(std::uint16_t machine) {
    static const std::map<std::uint16_t, std::string> machineMap = {
        {0x014c, "x86"},
        {0x8664, "x64"},
        {0x01c0, "ARM"},
        {0xAA64, "ARM64"}
    };

    const auto it = machineMap.find(machine);
    if (it != machineMap.end()) {
        return it->second;
    }
    return "Unknown";
}

bool HasSysExtension(const std::filesystem::path& path) {
    std::string ext = path.extension().string();
    std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return ext == ".sys";
}

} // namespace

namespace research {

AnalysisResult DriverAnalyzer::Analyze(const std::filesystem::path& path) const {
    AnalysisResult result;
    result.path = path;

    if (!std::filesystem::exists(path)) {
        result.findings.emplace_back("File does not exist.");
        return result;
    }

    result.fileSize = static_cast<std::size_t>(std::filesystem::file_size(path));
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) {
        result.findings.emplace_back("Unable to open driver file for analysis.");
        return result;
    }

    std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    if (bytes.empty()) {
        result.findings.emplace_back("File is empty.");
        return result;
    }

    std::uint16_t mzMagic = 0;
    if (!ReadValue(bytes, 0, mzMagic) || mzMagic != kDosMagic) {
        result.findings.emplace_back("Missing MZ header. Not a valid PE file.");
        return result;
    }

    std::uint32_t peOffset = 0;
    if (!ReadValue(bytes, 0x3C, peOffset)) {
        result.findings.emplace_back("Unable to read PE header offset.");
        return result;
    }

    std::uint32_t signature = 0;
    if (!ReadValue(bytes, peOffset, signature) || signature != kPeSignature) {
        result.findings.emplace_back("Invalid PE signature.");
        return result;
    }

    std::uint16_t machine = 0;
    std::uint16_t sectionCount = 0;
    std::uint16_t optionalHeaderSize = 0;
    if (!ReadValue(bytes, peOffset + 4, machine) ||
        !ReadValue(bytes, peOffset + 6, sectionCount) ||
        !ReadValue(bytes, peOffset + 20, optionalHeaderSize)) {
        result.findings.emplace_back("Unable to parse COFF header.");
        return result;
    }

    result.machine = MachineToString(machine);
    result.parsedPeHeaders = true;

    std::uint16_t optionalMagic = 0;
    if (!ReadValue(bytes, peOffset + 24, optionalMagic)) {
        result.findings.emplace_back("Unable to read optional header magic.");
        return result;
    }

    std::size_t subsystemOffset = 0;
    if (optionalMagic == 0x10b) {
        subsystemOffset = peOffset + 24 + 68;
    } else if (optionalMagic == 0x20b) {
        subsystemOffset = peOffset + 24 + 80;
    } else {
        result.findings.emplace_back("Unknown optional header format.");
        return result;
    }

    std::uint16_t subsystem = 0;
    if (!ReadValue(bytes, subsystemOffset, subsystem)) {
        result.findings.emplace_back("Unable to read subsystem information.");
        return result;
    }

    result.kernelDriverCandidate = HasSysExtension(path) || (subsystem == kSubsystemNative);
    if (!result.kernelDriverCandidate) {
        result.findings.emplace_back("File is a valid PE image but does not look like a kernel-mode driver.");
    }

    const std::size_t sectionTableOffset = peOffset + 24 + optionalHeaderSize;
    for (std::size_t i = 0; i < sectionCount; ++i) {
        const std::size_t sectionOffset = sectionTableOffset + i * kSectionHeaderSize;
        if (sectionOffset + kSectionHeaderSize > bytes.size()) {
            result.findings.emplace_back("Section table appears truncated.");
            break;
        }

        std::array<char, 8> rawName{};
        std::memcpy(rawName.data(), bytes.data() + sectionOffset, rawName.size());

        std::uint32_t virtualSize = 0;
        std::uint32_t rawSize = 0;
        std::uint32_t rawPtr = 0;
        std::uint32_t characteristics = 0;

        ReadValue(bytes, sectionOffset + 8, virtualSize);
        ReadValue(bytes, sectionOffset + 16, rawSize);
        ReadValue(bytes, sectionOffset + 20, rawPtr);
        ReadValue(bytes, sectionOffset + 36, characteristics);

        SectionSummary summary;
        summary.name = TrimSectionName(rawName);
        summary.virtualSize = virtualSize;
        summary.rawSize = rawSize;
        summary.isExecutable = (characteristics & kSectionExecutable) != 0;
        summary.isWritable = (characteristics & kSectionWritable) != 0;

        if (rawPtr < bytes.size()) {
            const auto boundedRaw = std::min<std::size_t>(rawSize, bytes.size() - rawPtr);
            summary.entropy = Entropy(bytes, rawPtr, boundedRaw);
        }

        if (summary.isExecutable && summary.isWritable) {
            result.findings.emplace_back("Section '" + summary.name + "' is writable and executable (review required).");
        }

        if (summary.entropy > 7.4) {
            result.findings.emplace_back("Section '" + summary.name + "' has high entropy (possible packing or encryption).");
        }

        result.sections.push_back(summary);
    }

    if (result.sections.empty()) {
        result.findings.emplace_back("No sections parsed from file.");
    }

    if (result.findings.empty()) {
        result.findings.emplace_back("No immediate high-risk indicators found in static metadata review.");
    }

    return result;
}

} // namespace research
