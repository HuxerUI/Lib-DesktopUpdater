#include <huxerui/desktopupdater.h>

#include <charconv>
#include <limits>

namespace huxerui::desktopupdater {

namespace {

bool IsDigit(char c) noexcept {
  return c >= '0' && c <= '9';
}

bool IsIdentChar(char c) noexcept {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-';
}

bool IsAllDigits(std::string_view s) noexcept {
  if (s.empty()) return false;
  for (char c : s) {
    if (!IsDigit(c)) return false;
  }
  return true;
}

std::optional<std::uint32_t> ParseCoreNumber(std::string_view part) noexcept {
  if (part.empty()) return std::nullopt;
  if (part.size() > 1 && part[0] == '0') return std::nullopt; // Leading zeros disallowed in SemVer 2.0.0
  for (char c : part) {
    if (!IsDigit(c)) return std::nullopt;
  }
  std::uint32_t value = 0;
  const auto [ptr, ec] = std::from_chars(part.data(), part.data() + part.size(), value);
  if (ec != std::errc{} || ptr != part.data() + part.size()) return std::nullopt;
  return value;
}

std::strong_ordering CompareNumericStrings(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) {
    return a.size() <=> b.size();
  }
  const int cmp = a.compare(b);
  if (cmp < 0) return std::strong_ordering::less;
  if (cmp > 0) return std::strong_ordering::greater;
  return std::strong_ordering::equal;
}

} // namespace

std::optional<SemVer> SemVer::Parse(std::string_view text, bool allow_v_prefix) {
  if (text.empty()) return std::nullopt;
  if (allow_v_prefix && (text[0] == 'v' || text[0] == 'V')) {
    text.remove_prefix(1);
    if (text.empty()) return std::nullopt;
  }

  std::string_view core_and_pre = text;
  std::string_view build_part;
  const std::size_t plus_pos = text.find('+');
  if (plus_pos != std::string_view::npos) {
    core_and_pre = text.substr(0, plus_pos);
    build_part = text.substr(plus_pos + 1);
    if (build_part.empty()) return std::nullopt;
    std::size_t start = 0;
    while (true) {
      const std::size_t dot = build_part.find('.', start);
      const std::string_view id =
          dot == std::string_view::npos ? build_part.substr(start) : build_part.substr(start, dot - start);
      if (id.empty()) return std::nullopt;
      for (char c : id) {
        if (!IsIdentChar(c)) return std::nullopt;
      }
      if (dot == std::string_view::npos) break;
      start = dot + 1;
    }
  }

  std::string_view core_part = core_and_pre;
  std::string_view pre_part;
  const std::size_t dash_pos = core_and_pre.find('-');
  if (dash_pos != std::string_view::npos) {
    core_part = core_and_pre.substr(0, dash_pos);
    pre_part = core_and_pre.substr(dash_pos + 1);
    if (pre_part.empty()) return std::nullopt;
  }

  const std::size_t dot1 = core_part.find('.');
  if (dot1 == std::string_view::npos) return std::nullopt;
  const std::size_t dot2 = core_part.find('.', dot1 + 1);
  if (dot2 == std::string_view::npos) return std::nullopt;
  if (core_part.find('.', dot2 + 1) != std::string_view::npos) return std::nullopt;

  const auto maj = ParseCoreNumber(core_part.substr(0, dot1));
  const auto min = ParseCoreNumber(core_part.substr(dot1 + 1, dot2 - dot1 - 1));
  const auto pat = ParseCoreNumber(core_part.substr(dot2 + 1));
  if (!maj || !min || !pat) return std::nullopt;

  SemVer result;
  result.major = *maj;
  result.minor = *min;
  result.patch = *pat;
  result.build_metadata = std::string(build_part);

  if (dash_pos != std::string_view::npos) {
    std::size_t start = 0;
    while (true) {
      const std::size_t dot = pre_part.find('.', start);
      const std::string_view id =
          dot == std::string_view::npos ? pre_part.substr(start) : pre_part.substr(start, dot - start);
      if (id.empty()) return std::nullopt;
      for (char c : id) {
        if (!IsIdentChar(c)) return std::nullopt;
      }
      if (IsAllDigits(id) && id.size() > 1 && id[0] == '0') {
        return std::nullopt; // Numeric prerelease identifiers must not have leading zeroes
      }
      result.prerelease.emplace_back(id);
      if (dot == std::string_view::npos) break;
      start = dot + 1;
    }
  }

  return result;
}

std::string SemVer::ToString() const {
  std::string out = std::to_string(major) + "." + std::to_string(minor) + "." + std::to_string(patch);
  if (!prerelease.empty()) {
    out.push_back('-');
    for (std::size_t i = 0; i < prerelease.size(); ++i) {
      if (i > 0) out.push_back('.');
      out += prerelease[i];
    }
  }
  if (!build_metadata.empty()) {
    out.push_back('+');
    out += build_metadata;
  }
  return out;
}

std::strong_ordering SemVer::operator<=>(const SemVer& other) const noexcept {
  if (auto cmp = major <=> other.major; cmp != 0) return cmp;
  if (auto cmp = minor <=> other.minor; cmp != 0) return cmp;
  if (auto cmp = patch <=> other.patch; cmp != 0) return cmp;

  const bool a_pre = !prerelease.empty();
  const bool b_pre = !other.prerelease.empty();
  if (!a_pre && !b_pre) return std::strong_ordering::equal;
  if (a_pre && !b_pre) return std::strong_ordering::less;    // Prerelease < stable
  if (!a_pre && b_pre) return std::strong_ordering::greater; // Stable > prerelease

  const std::size_t count = prerelease.size() < other.prerelease.size() ? prerelease.size() : other.prerelease.size();
  for (std::size_t i = 0; i < count; ++i) {
    const std::string_view a = prerelease[i];
    const std::string_view b = other.prerelease[i];
    if (a == b) continue;
    const bool a_num = IsAllDigits(a);
    const bool b_num = IsAllDigits(b);
    if (a_num && b_num) {
      return CompareNumericStrings(a, b);
    }
    if (a_num != b_num) {
      return a_num ? std::strong_ordering::less : std::strong_ordering::greater;
    }
    const int cmp = a.compare(b);
    return cmp < 0 ? std::strong_ordering::less : std::strong_ordering::greater;
  }
  return prerelease.size() <=> other.prerelease.size();
}

bool SemVer::operator==(const SemVer& other) const noexcept {
  return (*this <=> other) == std::strong_ordering::equal;
}

std::string_view ToString(PlatformKind platform) noexcept {
  switch (platform) {
    case PlatformKind::Windows: return "windows";
    case PlatformKind::MacOS: return "macos";
    case PlatformKind::Linux: return "linux";
    case PlatformKind::Android: return "android";
    case PlatformKind::IOS: return "ios";
    case PlatformKind::Web: return "web";
    case PlatformKind::Unknown: return "unknown";
  }
  return "unknown";
}

std::string_view ToString(Architecture architecture) noexcept {
  switch (architecture) {
    case Architecture::X64: return "x64";
    case Architecture::Arm64: return "arm64";
    case Architecture::X86: return "x86";
    case Architecture::Unknown: return "unknown";
  }
  return "unknown";
}

std::string_view ToString(PackageFormat format) noexcept {
  switch (format) {
    case PackageFormat::WindowsSetupExe: return "windows_setup_exe";
    case PackageFormat::MacOsDmg: return "macos_dmg";
    case PackageFormat::LinuxAppImage: return "linux_appimage";
    case PackageFormat::MacOsAppZip: return "macos_app_zip";
    case PackageFormat::PortableZip: return "portable_zip";
    case PackageFormat::LinuxDeb: return "linux_deb";
    case PackageFormat::LinuxRpm: return "linux_rpm";
    case PackageFormat::TarGzip: return "tar_gzip";
  }
  return "unknown";
}

} // namespace huxerui::desktopupdater
