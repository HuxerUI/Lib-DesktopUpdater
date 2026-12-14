#include "updater_internal.h"

#include <charconv>
#include <cmath>
#include <cstdlib>
#include <sstream>

namespace huxerui::desktopupdater::detail {

namespace {

constexpr std::size_t kMaxJsonDepth = 64;

class JsonParser final {
public:
  explicit JsonParser(std::string_view input) : input_(input) {}

  UpdateResult<JsonValue> Parse() {
    // Strip UTF-8 BOM if present.
    if (input_.size() >= 3 && static_cast<unsigned char>(input_[0]) == 0xEF &&
        static_cast<unsigned char>(input_[1]) == 0xBB && static_cast<unsigned char>(input_[2]) == 0xBF) {
      pos_ = 3;
    }
    SkipWhitespace();
    auto val = ParseValue(0);
    if (!val.Succeeded()) return val;
    SkipWhitespace();
    if (pos_ != input_.size()) {
      return Fail<JsonValue>(UpdateErrorCode::ManifestInvalid, "Unexpected trailing characters in JSON");
    }
    return val;
  }

private:
  void SkipWhitespace() noexcept {
    while (pos_ < input_.size()) {
      const char c = input_[pos_];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  UpdateResult<JsonValue> ParseValue(std::size_t depth) {
    if (depth > kMaxJsonDepth) {
      return Fail<JsonValue>(UpdateErrorCode::ManifestInvalid, "JSON nesting depth exceeded limit");
    }
    SkipWhitespace();
    if (pos_ >= input_.size()) {
      return Fail<JsonValue>(UpdateErrorCode::ManifestInvalid, "Unexpected end of JSON input");
    }
    const char c = input_[pos_];
    if (c == '{') return ParseObject(depth + 1);
    if (c == '[') return ParseArray(depth + 1);
    if (c == '"') {
      auto s = ParseString();
      if (!s.Succeeded()) return UpdateResult<JsonValue>::Failure(s.Error());
      return UpdateResult<JsonValue>::Success(JsonValue{.data = std::move(s).Value()});
    }
    if (c == 't') return ParseLiteral("true", JsonValue{.data = true});
    if (c == 'f') return ParseLiteral("false", JsonValue{.data = false});
    if (c == 'n') return ParseLiteral("null", JsonValue{.data = nullptr});
    if (c == '-' || (c >= '0' && c <= '9')) return ParseNumber();
    return Fail<JsonValue>(UpdateErrorCode::ManifestInvalid, "Unexpected token in JSON");
  }

  UpdateResult<JsonValue> ParseLiteral(std::string_view expected, JsonValue value) {
    if (input_.substr(pos_, expected.size()) != expected) {
      return Fail<JsonValue>(UpdateErrorCode::ManifestInvalid, "Invalid JSON literal");
    }
    pos_ += expected.size();
    return UpdateResult<JsonValue>::Success(std::move(value));
  }

  static void AppendUtf8(std::string& out, std::uint32_t cp) {
    if (cp <= 0x7F) {
      out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
      out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
      out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
      out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
  }

  std::optional<std::uint16_t> ParseHex4() noexcept {
    if (pos_ + 4 > input_.size()) return std::nullopt;
    std::uint16_t value = 0;
    for (int i = 0; i < 4; ++i) {
      const char c = input_[pos_++];
      value <<= 4;
      if (c >= '0' && c <= '9') {
        value |= static_cast<std::uint16_t>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        value |= static_cast<std::uint16_t>(10 + (c - 'a'));
      } else if (c >= 'A' && c <= 'F') {
        value |= static_cast<std::uint16_t>(10 + (c - 'A'));
      } else {
        return std::nullopt;
      }
    }
    return value;
  }

  UpdateResult<std::string> ParseString() {
    if (pos_ >= input_.size() || input_[pos_] != '"') {
      return Fail<std::string>(UpdateErrorCode::ManifestInvalid, "Expected '\"' in JSON string");
    }
    ++pos_;
    std::string out;
    while (pos_ < input_.size()) {
      const unsigned char uc = static_cast<unsigned char>(input_[pos_++]);
      if (uc == '"') {
        return UpdateResult<std::string>::Success(std::move(out));
      }
      if (uc < 0x20) {
        return Fail<std::string>(UpdateErrorCode::ManifestInvalid, "Unescaped control character in JSON string");
      }
      if (uc != '\\') {
        out.push_back(static_cast<char>(uc));
        continue;
      }
      if (pos_ >= input_.size()) {
        return Fail<std::string>(UpdateErrorCode::ManifestInvalid, "Truncated escape sequence in JSON string");
      }
      const char esc = input_[pos_++];
      switch (esc) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': {
          const auto code1 = ParseHex4();
          if (!code1) {
            return Fail<std::string>(UpdateErrorCode::ManifestInvalid, "Invalid \\uXXXX escape in JSON string");
          }
          std::uint32_t cp = *code1;
          if (cp >= 0xD800 && cp <= 0xDBFF) {
            if (pos_ + 2 > input_.size() || input_[pos_] != '\\' || input_[pos_ + 1] != 'u') {
              return Fail<std::string>(UpdateErrorCode::ManifestInvalid, "Missing low surrogate in JSON string");
            }
            pos_ += 2;
            const auto code2 = ParseHex4();
            if (!code2 || *code2 < 0xDC00 || *code2 > 0xDFFF) {
              return Fail<std::string>(UpdateErrorCode::ManifestInvalid, "Invalid low surrogate in JSON string");
            }
            cp = 0x10000 + (((cp - 0xD800) << 10) | (*code2 - 0xDC00));
          } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
            return Fail<std::string>(UpdateErrorCode::ManifestInvalid, "Unexpected lone low surrogate in JSON string");
          }
          AppendUtf8(out, cp);
          break;
        }
        default:
          return Fail<std::string>(UpdateErrorCode::ManifestInvalid, "Unknown escape sequence in JSON string");
      }
    }
    return Fail<std::string>(UpdateErrorCode::ManifestInvalid, "Unterminated JSON string");
  }

  UpdateResult<JsonValue> ParseNumber() {
    const std::size_t start = pos_;
    if (input_[pos_] == '-') ++pos_;
    if (pos_ >= input_.size()) {
      return Fail<JsonValue>(UpdateErrorCode::ManifestInvalid, "Invalid JSON number");
    }
    if (input_[pos_] == '0') {
      ++pos_;
    } else if (input_[pos_] >= '1' && input_[pos_] <= '9') {
      while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') ++pos_;
    } else {
      return Fail<JsonValue>(UpdateErrorCode::ManifestInvalid, "Invalid JSON number");
    }

    bool is_float = false;
    if (pos_ < input_.size() && input_[pos_] == '.') {
      is_float = true;
      ++pos_;
      if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
        return Fail<JsonValue>(UpdateErrorCode::ManifestInvalid, "Invalid fractional part in JSON number");
      }
      while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') ++pos_;
    }
    if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
      is_float = true;
      ++pos_;
      if (pos_ < input_.size() && (input_[pos_] == '+' || input_[pos_] == '-')) ++pos_;
      if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
        return Fail<JsonValue>(UpdateErrorCode::ManifestInvalid, "Invalid exponent in JSON number");
      }
      while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') ++pos_;
    }

    const std::string_view token = input_.substr(start, pos_ - start);
    if (!is_float) {
      std::int64_t iv = 0;
      const auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), iv);
      if (ec == std::errc{} && ptr == token.data() + token.size()) {
        return UpdateResult<JsonValue>::Success(JsonValue{.data = iv});
      }
    }
    std::string tmp(token);
    char* end = nullptr;
    const double dv = std::strtod(tmp.c_str(), &end);
    if (end != tmp.c_str() + tmp.size() || !std::isfinite(dv)) {
      return Fail<JsonValue>(UpdateErrorCode::ManifestInvalid, "JSON number out of range");
    }
    return UpdateResult<JsonValue>::Success(JsonValue{.data = dv});
  }

  UpdateResult<JsonValue> ParseArray(std::size_t depth) {
    ++pos_; // skip '['
    JsonValue::Array arr;
    SkipWhitespace();
    if (pos_ < input_.size() && input_[pos_] == ']') {
      ++pos_;
      return UpdateResult<JsonValue>::Success(JsonValue{.data = std::move(arr)});
    }
    while (true) {
      auto item = ParseValue(depth);
      if (!item.Succeeded()) return item;
      arr.push_back(std::move(item).Value());
      SkipWhitespace();
      if (pos_ >= input_.size()) {
        return Fail<JsonValue>(UpdateErrorCode::ManifestInvalid, "Unterminated JSON array");
      }
      if (input_[pos_] == ']') {
        ++pos_;
        return UpdateResult<JsonValue>::Success(JsonValue{.data = std::move(arr)});
      }
      if (input_[pos_] != ',') {
        return Fail<JsonValue>(UpdateErrorCode::ManifestInvalid, "Expected ',' or ']' in JSON array");
      }
      ++pos_;
    }
  }

  UpdateResult<JsonValue> ParseObject(std::size_t depth) {
    ++pos_; // skip '{'
    JsonValue::Object obj;
    SkipWhitespace();
    if (pos_ < input_.size() && input_[pos_] == '}') {
      ++pos_;
      return UpdateResult<JsonValue>::Success(JsonValue{.data = std::move(obj)});
    }
    while (true) {
      SkipWhitespace();
      auto key = ParseString();
      if (!key.Succeeded()) return UpdateResult<JsonValue>::Failure(key.Error());
      SkipWhitespace();
      if (pos_ >= input_.size() || input_[pos_] != ':') {
        return Fail<JsonValue>(UpdateErrorCode::ManifestInvalid, "Expected ':' after JSON object key");
      }
      ++pos_;
      auto val = ParseValue(depth);
      if (!val.Succeeded()) return val;
      obj.insert_or_assign(std::move(key).Value(), std::move(val).Value());
      SkipWhitespace();
      if (pos_ >= input_.size()) {
        return Fail<JsonValue>(UpdateErrorCode::ManifestInvalid, "Unterminated JSON object");
      }
      if (input_[pos_] == '}') {
        ++pos_;
        return UpdateResult<JsonValue>::Success(JsonValue{.data = std::move(obj)});
      }
      if (input_[pos_] != ',') {
        return Fail<JsonValue>(UpdateErrorCode::ManifestInvalid, "Expected ',' or '}' in JSON object");
      }
      ++pos_;
    }
  }

  std::string_view input_;
  std::size_t pos_ = 0;
};

void WriteEscapedString(std::string& out, std::string_view s) {
  out.push_back('"');
  static constexpr char kHex[] = "0123456789abcdef";
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          out += "\\u00";
          out.push_back(kHex[(c >> 4) & 0xF]);
          out.push_back(kHex[c & 0xF]);
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
}

void SerializeInto(std::string& out, const JsonValue& v) {
  if (v.IsNull()) {
    out += "null";
  } else if (const auto* b = std::get_if<bool>(&v.data)) {
    out += (*b ? "true" : "false");
  } else if (const auto* i = std::get_if<std::int64_t>(&v.data)) {
    out += std::to_string(*i);
  } else if (const auto* d = std::get_if<double>(&v.data)) {
    std::ostringstream oss;
    oss << *d;
    out += oss.str();
  } else if (const auto* s = std::get_if<std::string>(&v.data)) {
    WriteEscapedString(out, *s);
  } else if (const auto* arr = std::get_if<JsonValue::Array>(&v.data)) {
    out.push_back('[');
    for (std::size_t idx = 0; idx < arr->size(); ++idx) {
      if (idx > 0) out.push_back(',');
      SerializeInto(out, (*arr)[idx]);
    }
    out.push_back(']');
  } else if (const auto* obj = std::get_if<JsonValue::Object>(&v.data)) {
    out.push_back('{');
    bool first = true;
    for (const auto& [k, val] : *obj) {
      if (!first) out.push_back(',');
      first = false;
      WriteEscapedString(out, k);
      out.push_back(':');
      SerializeInto(out, val);
    }
    out.push_back('}');
  }
}

} // namespace

UpdateResult<JsonValue> ParseJson(std::string_view text) {
  JsonParser parser(text);
  return parser.Parse();
}

std::string SerializeJson(const JsonValue& value) {
  std::string out;
  SerializeInto(out, value);
  return out;
}

} // namespace huxerui::desktopupdater::detail
