#include "updater_internal.h"

#include <algorithm>
#include <cstring>

namespace huxerui::desktopupdater {

namespace detail {

namespace {

constexpr std::array<std::uint32_t, 64> kSha256K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

constexpr std::uint32_t Rotr32(std::uint32_t x, unsigned n) noexcept {
  return (x >> n) | (x << (32u - n));
}

constexpr std::array<std::uint64_t, 80> kSha512K = {
    0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full, 0xe9b5dba58189dbbcull,
    0x3956c25bf348b538ull, 0x59f111f1b605d019ull, 0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull,
    0xd807aa98a3030242ull, 0x12835b0145706fbeull, 0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull,
    0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull, 0xc19bf174cf692694ull,
    0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull, 0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull,
    0x2de92c6f592b0275ull, 0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull,
    0x983e5152ee66dfabull, 0xa831c66d2db43210ull, 0xb00327c898fb213full, 0xbf597fc7beef0ee4ull,
    0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull, 0x06ca6351e003826full, 0x142929670a0e6e70ull,
    0x27b70a8546d22ffcull, 0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull, 0x53380d139d95b3dfull,
    0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull, 0x92722c851482353bull,
    0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull, 0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull,
    0xd192e819d6ef5218ull, 0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull,
    0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull, 0x2748774cdf8eeb99ull, 0x34b0bcb5e19b48a8ull,
    0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull, 0x5b9cca4f7763e373ull, 0x682e6ff3d6b2b8a3ull,
    0x748f82ee5defb2fcull, 0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
    0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull, 0xc67178f2e372532bull,
    0xca273eceea26619cull, 0xd186b8c721c0c207ull, 0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull,
    0x06f067aa72176fbaull, 0x0a637dc5a2c898a6ull, 0x113f9804bef90daeull, 0x1b710b35131c471bull,
    0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull, 0x431d67c49c100d4cull,
    0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull, 0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull,
};

constexpr std::uint64_t Rotr64(std::uint64_t x, unsigned n) noexcept {
  return (x >> n) | (x << (64u - n));
}

using Gf = std::array<std::int64_t, 16>;

constexpr Gf kGf0 = {0};
constexpr Gf kGf1 = {1};
constexpr Gf kD = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
                   0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203};
constexpr Gf kD2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
                    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406};
constexpr Gf kBx = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
                    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169};
constexpr Gf kBy = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666};
constexpr Gf kSqrtM1 = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
                        0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83};

constexpr std::array<std::uint8_t, 32> kOrderL = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
};

void Car25519(Gf& o) noexcept {
  for (int i = 0; i < 16; ++i) {
    o[i] += (1ll << 16);
    const std::int64_t c = o[i] >> 16;
    o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
    o[i] -= c << 16;
  }
}

void Sel25519(Gf& p, Gf& q, int b) noexcept {
  const std::int64_t c = ~(static_cast<std::int64_t>(b) - 1);
  for (int i = 0; i < 16; ++i) {
    const std::int64_t t = c & (p[i] ^ q[i]);
    p[i] ^= t;
    q[i] ^= t;
  }
}

void Pack25519(std::uint8_t out[32], const Gf& n) noexcept {
  Gf m{};
  Gf t = n;
  Car25519(t);
  Car25519(t);
  Car25519(t);
  for (int j = 0; j < 2; ++j) {
    m[0] = t[0] - 0xffed;
    for (int i = 1; i < 15; ++i) {
      m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
      m[i - 1] &= 0xffff;
    }
    m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
    const int b = static_cast<int>((m[15] >> 16) & 1);
    m[14] &= 0xffff;
    Sel25519(t, m, 1 - b);
  }
  for (int i = 0; i < 16; ++i) {
    out[2 * i] = static_cast<std::uint8_t>(t[i] & 0xff);
    out[2 * i + 1] = static_cast<std::uint8_t>(t[i] >> 8);
  }
}

bool Neq25519(const Gf& a, const Gf& b) noexcept {
  std::uint8_t c[32];
  std::uint8_t d[32];
  Pack25519(c, a);
  Pack25519(d, b);
  std::uint8_t diff = 0;
  for (int i = 0; i < 32; ++i) diff |= static_cast<std::uint8_t>(c[i] ^ d[i]);
  return diff != 0;
}

std::uint8_t Par25519(const Gf& a) noexcept {
  std::uint8_t d[32];
  Pack25519(d, a);
  return static_cast<std::uint8_t>(d[0] & 1u);
}

void Unpack25519(Gf& o, const std::uint8_t n[32]) noexcept {
  for (int i = 0; i < 16; ++i) {
    o[i] = static_cast<std::int64_t>(n[2 * i]) + (static_cast<std::int64_t>(n[2 * i + 1]) << 8);
  }
  o[15] &= 0x7fff;
}

Gf GfAdd(const Gf& a, const Gf& b) noexcept {
  Gf o{};
  for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
  return o;
}

Gf GfSub(const Gf& a, const Gf& b) noexcept {
  Gf o{};
  for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
  return o;
}

Gf GfMul(const Gf& a, const Gf& b) noexcept {
  std::array<std::int64_t, 31> t{};
  for (int i = 0; i < 16; ++i) {
    for (int j = 0; j < 16; ++j) {
      t[i + j] += a[i] * b[j];
    }
  }
  for (int i = 0; i < 15; ++i) t[i] += 38 * t[i + 16];
  Gf o{};
  for (int i = 0; i < 16; ++i) o[i] = t[i];
  Car25519(o);
  Car25519(o);
  return o;
}

Gf GfSqr(const Gf& a) noexcept {
  return GfMul(a, a);
}

Gf GfInv(const Gf& i) noexcept {
  Gf c = i;
  for (int a = 253; a >= 0; --a) {
    c = GfSqr(c);
    if (a != 2 && a != 4) c = GfMul(c, i);
  }
  return c;
}

Gf Pow2523(const Gf& i) noexcept {
  Gf c = i;
  for (int a = 250; a >= 0; --a) {
    c = GfSqr(c);
    if (a != 1) c = GfMul(c, i);
  }
  return c;
}

using Point = std::array<Gf, 4>; // Extended coordinates (X, Y, Z, T)

void PointAdd(Point& p, const Point& q) noexcept {
  const Gf a = GfMul(GfSub(p[1], p[0]), GfSub(q[1], q[0]));
  const Gf b = GfMul(GfAdd(p[1], p[0]), GfAdd(q[1], q[0]));
  const Gf c = GfMul(GfMul(p[3], q[3]), kD2);
  const Gf d = GfMul(GfMul(p[2], q[2]), GfAdd(kGf1, kGf1));
  const Gf e = GfSub(b, a);
  const Gf f = GfSub(d, c);
  const Gf g = GfAdd(d, c);
  const Gf h = GfAdd(b, a);

  p[0] = GfMul(e, f);
  p[1] = GfMul(h, g);
  p[2] = GfMul(g, f);
  p[3] = GfMul(e, h);
}

void PointCSwap(Point& p, Point& q, std::uint8_t b) noexcept {
  for (int i = 0; i < 4; ++i) Sel25519(p[i], q[i], b);
}

void PackPoint(std::uint8_t r[32], const Point& p) noexcept {
  const Gf zi = GfInv(p[2]);
  const Gf tx = GfMul(p[0], zi);
  const Gf ty = GfMul(p[1], zi);
  Pack25519(r, ty);
  r[31] ^= static_cast<std::uint8_t>(Par25519(tx) << 7);
}

void ScalarMult(Point& p, Point q, const std::uint8_t s[32]) noexcept {
  p[0] = kGf0;
  p[1] = kGf1;
  p[2] = kGf1;
  p[3] = kGf0;
  for (int i = 255; i >= 0; --i) {
    const std::uint8_t b = static_cast<std::uint8_t>((s[i / 8] >> (i & 7)) & 1u);
    PointCSwap(p, q, b);
    PointAdd(q, p);
    PointAdd(p, p);
    PointCSwap(p, q, b);
  }
}

void ScalarMultBase(Point& p, const std::uint8_t s[32]) noexcept {
  Point q;
  q[0] = kBx;
  q[1] = kBy;
  q[2] = kGf1;
  q[3] = GfMul(kBx, kBy);
  ScalarMult(p, q, s);
}

bool IsCanonicalY(const std::uint8_t p[32]) noexcept {
  // Check y = (p with top bit cleared) < 2^255 - 19.
  // 2^255 - 19 in little-endian: byte 0 is 0xed, bytes 1..30 are 0xff, byte 31 is 0x7f.
  const std::uint8_t top = static_cast<std::uint8_t>(p[31] & 0x7fu);
  if (top < 0x7fu) return true;
  for (int i = 30; i >= 1; --i) {
    if (p[i] < 0xffu) return true;
  }
  return p[0] < 0xedu;
}

bool UnpackNeg(Point& r, const std::uint8_t p[32]) noexcept {
  if (!IsCanonicalY(p)) return false;
  r[2] = kGf1;
  Unpack25519(r[1], p);
  const Gf num = GfSub(GfSqr(r[1]), kGf1);
  const Gf den = GfAdd(GfMul(GfSqr(r[1]), kD), kGf1);
  const Gf den2 = GfSqr(den);
  const Gf den4 = GfSqr(den2);
  const Gf den6 = GfMul(den4, den2);
  Gf t = GfMul(den6, num);
  t = GfMul(t, den);
  t = Pow2523(t);
  t = GfMul(t, num);
  t = GfMul(t, den);
  t = GfMul(t, den);
  r[0] = GfMul(t, den);

  const Gf chk = GfMul(GfSqr(r[0]), den);
  if (Neq25519(chk, num)) {
    r[0] = GfMul(r[0], kSqrtM1);
  }
  const Gf chk2 = GfMul(GfSqr(r[0]), den);
  if (Neq25519(chk2, num)) {
    return false;
  }
  if (Par25519(r[0]) == static_cast<std::uint8_t>(p[31] >> 7)) {
    r[0] = GfSub(kGf0, r[0]);
  }
  r[3] = GfMul(r[0], r[1]);
  return true;
}

void ModL(std::uint8_t r[32], std::int64_t x[64]) noexcept {
  for (int i = 63; i >= 32; --i) {
    std::int64_t carry = 0;
    for (int j = i - 32; j < i - 12; ++j) {
      x[j] += carry - 16 * x[i] * static_cast<std::int64_t>(kOrderL[j - (i - 32)]);
      carry = (x[j] + 128) >> 8;
      x[j] -= carry << 8;
    }
    x[i - 12] += carry;
    x[i] = 0;
  }
  std::int64_t carry = 0;
  for (int j = 0; j < 32; ++j) {
    x[j] += carry - (x[31] >> 4) * static_cast<std::int64_t>(kOrderL[j]);
    carry = x[j] >> 8;
    x[j] &= 255;
  }
  for (int j = 0; j < 32; ++j) {
    x[j] -= carry * static_cast<std::int64_t>(kOrderL[j]);
  }
  for (int i = 0; i < 32; ++i) {
    x[i + 1] += x[i] >> 8;
    r[i] = static_cast<std::uint8_t>(x[i] & 255);
  }
}

void Reduce64(std::uint8_t out[32], const std::uint8_t in[64]) noexcept {
  std::int64_t x[64];
  for (int i = 0; i < 64; ++i) x[i] = static_cast<std::int64_t>(in[i]);
  ModL(out, x);
}

bool IsScalarCanonical(const std::uint8_t s[32]) noexcept {
  for (int i = 31; i >= 0; --i) {
    if (s[i] < kOrderL[i]) return true;
    if (s[i] > kOrderL[i]) return false;
  }
  return false; // s == L is NOT canonical
}

} // namespace

void Sha256Hasher::Reset() noexcept {
  state_ = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
            0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
  buffer_len_ = 0;
  total_bits_ = 0;
}

void Sha256Hasher::ProcessBlock(const std::uint8_t block[64]) noexcept {
  std::uint32_t w[64];
  for (int i = 0; i < 16; ++i) {
    w[i] = (static_cast<std::uint32_t>(block[i * 4]) << 24) |
           (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16) |
           (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8) |
           static_cast<std::uint32_t>(block[i * 4 + 3]);
  }
  for (int i = 16; i < 64; ++i) {
    const std::uint32_t s0 = Rotr32(w[i - 15], 7) ^ Rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
    const std::uint32_t s1 = Rotr32(w[i - 2], 17) ^ Rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }

  std::uint32_t a = state_[0];
  std::uint32_t b = state_[1];
  std::uint32_t c = state_[2];
  std::uint32_t d = state_[3];
  std::uint32_t e = state_[4];
  std::uint32_t f = state_[5];
  std::uint32_t g = state_[6];
  std::uint32_t h = state_[7];

  for (int i = 0; i < 64; ++i) {
    const std::uint32_t S1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25);
    const std::uint32_t ch = (e & f) ^ ((~e) & g);
    const std::uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
    const std::uint32_t S0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22);
    const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    const std::uint32_t temp2 = S0 + maj;

    h = g;
    g = f;
    f = e;
    e = d + temp1;
    d = c;
    c = b;
    b = a;
    a = temp1 + temp2;
  }

  state_[0] += a;
  state_[1] += b;
  state_[2] += c;
  state_[3] += d;
  state_[4] += e;
  state_[5] += f;
  state_[6] += g;
  state_[7] += h;
}

void Sha256Hasher::Update(std::span<const std::byte> data) noexcept {
  const auto* ptr = reinterpret_cast<const std::uint8_t*>(data.data());
  std::size_t remaining = data.size();
  total_bits_ += static_cast<std::uint64_t>(remaining) * 8u;

  if (buffer_len_ > 0) {
    const std::size_t take = std::min(remaining, 64 - buffer_len_);
    std::memcpy(buffer_.data() + buffer_len_, ptr, take);
    buffer_len_ += take;
    ptr += take;
    remaining -= take;
    if (buffer_len_ == 64) {
      ProcessBlock(buffer_.data());
      buffer_len_ = 0;
    }
  }
  while (remaining >= 64) {
    ProcessBlock(ptr);
    ptr += 64;
    remaining -= 64;
  }
  if (remaining > 0) {
    std::memcpy(buffer_.data(), ptr, remaining);
    buffer_len_ = remaining;
  }
}

std::array<std::uint8_t, 32> Sha256Hasher::Finalize() noexcept {
  buffer_[buffer_len_++] = 0x80u;
  if (buffer_len_ > 56) {
    std::memset(buffer_.data() + buffer_len_, 0, 64 - buffer_len_);
    ProcessBlock(buffer_.data());
    buffer_len_ = 0;
  }
  std::memset(buffer_.data() + buffer_len_, 0, 56 - buffer_len_);
  for (int i = 0; i < 8; ++i) {
    buffer_[56 + i] = static_cast<std::uint8_t>((total_bits_ >> (56 - i * 8)) & 0xffu);
  }
  ProcessBlock(buffer_.data());

  std::array<std::uint8_t, 32> out{};
  for (int i = 0; i < 8; ++i) {
    out[i * 4] = static_cast<std::uint8_t>((state_[i] >> 24) & 0xffu);
    out[i * 4 + 1] = static_cast<std::uint8_t>((state_[i] >> 16) & 0xffu);
    out[i * 4 + 2] = static_cast<std::uint8_t>((state_[i] >> 8) & 0xffu);
    out[i * 4 + 3] = static_cast<std::uint8_t>(state_[i] & 0xffu);
  }
  return out;
}

std::string Sha256Hasher::FinalizeHex() {
  const auto digest = Finalize();
  return BytesToHexLower(digest);
}

void Sha512Hasher::Reset() noexcept {
  state_ = {0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull,
            0x510e527fade682d1ull, 0x9b05688c2b3e6c1full, 0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull};
  buffer_len_ = 0;
  total_bytes_lo_ = 0;
  total_bytes_hi_ = 0;
}

void Sha512Hasher::ProcessBlock(const std::uint8_t block[128]) noexcept {
  std::uint64_t w[80];
  for (int i = 0; i < 16; ++i) {
    w[i] = (static_cast<std::uint64_t>(block[i * 8]) << 56) |
           (static_cast<std::uint64_t>(block[i * 8 + 1]) << 48) |
           (static_cast<std::uint64_t>(block[i * 8 + 2]) << 40) |
           (static_cast<std::uint64_t>(block[i * 8 + 3]) << 32) |
           (static_cast<std::uint64_t>(block[i * 8 + 4]) << 24) |
           (static_cast<std::uint64_t>(block[i * 8 + 5]) << 16) |
           (static_cast<std::uint64_t>(block[i * 8 + 6]) << 8) |
           static_cast<std::uint64_t>(block[i * 8 + 7]);
  }
  for (int i = 16; i < 80; ++i) {
    const std::uint64_t s0 = Rotr64(w[i - 15], 1) ^ Rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
    const std::uint64_t s1 = Rotr64(w[i - 2], 19) ^ Rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }

  std::uint64_t a = state_[0];
  std::uint64_t b = state_[1];
  std::uint64_t c = state_[2];
  std::uint64_t d = state_[3];
  std::uint64_t e = state_[4];
  std::uint64_t f = state_[5];
  std::uint64_t g = state_[6];
  std::uint64_t h = state_[7];

  for (int i = 0; i < 80; ++i) {
    const std::uint64_t S1 = Rotr64(e, 14) ^ Rotr64(e, 18) ^ Rotr64(e, 41);
    const std::uint64_t ch = (e & f) ^ ((~e) & g);
    const std::uint64_t temp1 = h + S1 + ch + kSha512K[i] + w[i];
    const std::uint64_t S0 = Rotr64(a, 28) ^ Rotr64(a, 34) ^ Rotr64(a, 39);
    const std::uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
    const std::uint64_t temp2 = S0 + maj;

    h = g;
    g = f;
    f = e;
    e = d + temp1;
    d = c;
    c = b;
    b = a;
    a = temp1 + temp2;
  }

  state_[0] += a;
  state_[1] += b;
  state_[2] += c;
  state_[3] += d;
  state_[4] += e;
  state_[5] += f;
  state_[6] += g;
  state_[7] += h;
}

void Sha512Hasher::Update(std::span<const std::byte> data) noexcept {
  const auto* ptr = reinterpret_cast<const std::uint8_t*>(data.data());
  std::size_t remaining = data.size();
  const std::uint64_t prev_lo = total_bytes_lo_;
  total_bytes_lo_ += static_cast<std::uint64_t>(remaining);
  if (total_bytes_lo_ < prev_lo) ++total_bytes_hi_;

  if (buffer_len_ > 0) {
    const std::size_t take = std::min(remaining, 128 - buffer_len_);
    std::memcpy(buffer_.data() + buffer_len_, ptr, take);
    buffer_len_ += take;
    ptr += take;
    remaining -= take;
    if (buffer_len_ == 128) {
      ProcessBlock(buffer_.data());
      buffer_len_ = 0;
    }
  }
  while (remaining >= 128) {
    ProcessBlock(ptr);
    ptr += 128;
    remaining -= 128;
  }
  if (remaining > 0) {
    std::memcpy(buffer_.data(), ptr, remaining);
    buffer_len_ = remaining;
  }
}

std::array<std::uint8_t, 64> Sha512Hasher::Finalize() noexcept {
  const std::uint64_t bits_lo = total_bytes_lo_ << 3;
  const std::uint64_t bits_hi = (total_bytes_hi_ << 3) | (total_bytes_lo_ >> 61);

  buffer_[buffer_len_++] = 0x80u;
  if (buffer_len_ > 112) {
    std::memset(buffer_.data() + buffer_len_, 0, 128 - buffer_len_);
    ProcessBlock(buffer_.data());
    buffer_len_ = 0;
  }
  std::memset(buffer_.data() + buffer_len_, 0, 112 - buffer_len_);
  for (int i = 0; i < 8; ++i) {
    buffer_[112 + i] = static_cast<std::uint8_t>((bits_hi >> (56 - i * 8)) & 0xffu);
    buffer_[120 + i] = static_cast<std::uint8_t>((bits_lo >> (56 - i * 8)) & 0xffu);
  }
  ProcessBlock(buffer_.data());

  std::array<std::uint8_t, 64> out{};
  for (int i = 0; i < 8; ++i) {
    for (int j = 0; j < 8; ++j) {
      out[i * 8 + j] = static_cast<std::uint8_t>((state_[i] >> (56 - j * 8)) & 0xffu);
    }
  }
  return out;
}

std::string BytesToHexLower(std::span<const std::uint8_t> bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (std::uint8_t b : bytes) {
    out.push_back(kHex[(b >> 4) & 0x0f]);
    out.push_back(kHex[b & 0x0f]);
  }
  return out;
}

std::optional<std::vector<std::uint8_t>> HexToBytes(std::string_view hex) {
  if (hex.size() % 2 != 0) return std::nullopt;
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  std::vector<std::uint8_t> out;
  out.reserve(hex.size() / 2);
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    const int hi = nibble(hex[i]);
    const int lo = nibble(hex[i + 1]);
    if (hi < 0 || lo < 0) return std::nullopt;
    out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
  }
  return out;
}

std::string Base64Encode(std::span<const std::uint8_t> bytes) {
  static constexpr char kTable[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((bytes.size() + 2) / 3) * 4);
  std::size_t i = 0;
  while (i + 3 <= bytes.size()) {
    const std::uint32_t v =
        (static_cast<std::uint32_t>(bytes[i]) << 16) |
        (static_cast<std::uint32_t>(bytes[i + 1]) << 8) |
        static_cast<std::uint32_t>(bytes[i + 2]);
    out.push_back(kTable[(v >> 18) & 0x3f]);
    out.push_back(kTable[(v >> 12) & 0x3f]);
    out.push_back(kTable[(v >> 6) & 0x3f]);
    out.push_back(kTable[v & 0x3f]);
    i += 3;
  }
  const std::size_t rem = bytes.size() - i;
  if (rem == 1) {
    const std::uint32_t v = static_cast<std::uint32_t>(bytes[i]) << 16;
    out.push_back(kTable[(v >> 18) & 0x3f]);
    out.push_back(kTable[(v >> 12) & 0x3f]);
    out.push_back('=');
    out.push_back('=');
  } else if (rem == 2) {
    const std::uint32_t v =
        (static_cast<std::uint32_t>(bytes[i]) << 16) |
        (static_cast<std::uint32_t>(bytes[i + 1]) << 8);
    out.push_back(kTable[(v >> 18) & 0x3f]);
    out.push_back(kTable[(v >> 12) & 0x3f]);
    out.push_back(kTable[(v >> 6) & 0x3f]);
    out.push_back('=');
  }
  return out;
}

std::optional<std::vector<std::uint8_t>> Base64Decode(std::string_view input) {
  while (!input.empty() && (input.front() == ' ' || input.front() == '\t' || input.front() == '\r' || input.front() == '\n')) {
    input.remove_prefix(1);
  }
  while (!input.empty() && (input.back() == ' ' || input.back() == '\t' || input.back() == '\r' || input.back() == '\n')) {
    input.remove_suffix(1);
  }
  if (input.empty()) return std::vector<std::uint8_t>{};
  if (input.size() % 4 != 0) return std::nullopt;

  auto decode_char = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };

  std::vector<std::uint8_t> out;
  out.reserve((input.size() / 4) * 3);
  for (std::size_t i = 0; i < input.size(); i += 4) {
    const int a = decode_char(input[i]);
    const int b = decode_char(input[i + 1]);
    if (a < 0 || b < 0) return std::nullopt;

    const bool pad2 = (input[i + 2] == '=');
    const bool pad3 = (input[i + 3] == '=');
    if ((pad2 || pad3) && (i + 4 != input.size())) return std::nullopt;
    if (pad2 && !pad3) return std::nullopt;

    if (pad2) {
      if ((b & 0x0f) != 0) return std::nullopt;
      out.push_back(static_cast<std::uint8_t>((a << 2) | (b >> 4)));
    } else if (pad3) {
      const int c = decode_char(input[i + 2]);
      if (c < 0 || (c & 0x03) != 0) return std::nullopt;
      out.push_back(static_cast<std::uint8_t>((a << 2) | (b >> 4)));
      out.push_back(static_cast<std::uint8_t>(((b & 0x0f) << 4) | (c >> 2)));
    } else {
      const int c = decode_char(input[i + 2]);
      const int d = decode_char(input[i + 3]);
      if (c < 0 || d < 0) return std::nullopt;
      out.push_back(static_cast<std::uint8_t>((a << 2) | (b >> 4)));
      out.push_back(static_cast<std::uint8_t>(((b & 0x0f) << 4) | (c >> 2)));
      out.push_back(static_cast<std::uint8_t>(((c & 0x03) << 6) | d));
    }
  }
  return out;
}

bool ConstantTimeEquals(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) return false;
  unsigned char diff = 0;
  for (std::size_t i = 0; i < a.size(); ++i) {
    diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
  }
  return diff == 0;
}

bool Ed25519VerifyRaw(std::span<const std::byte> message,
                      std::span<const std::uint8_t, 64> signature,
                      std::span<const std::uint8_t, 32> public_key) noexcept {
  const std::uint8_t* r_bytes = signature.data();
  const std::uint8_t* s_bytes = signature.data() + 32;
  if (!IsScalarCanonical(s_bytes)) {
    return false;
  }

  Point neg_a;
  if (!UnpackNeg(neg_a, public_key.data())) {
    return false;
  }

  Sha512Hasher hasher;
  hasher.Update(std::as_bytes(std::span{r_bytes, 32}));
  hasher.Update(std::as_bytes(std::span{public_key.data(), 32}));
  hasher.Update(message);
  const auto h_digest = hasher.Finalize();

  std::uint8_t h_reduced[32];
  Reduce64(h_reduced, h_digest.data());

  Point sb;
  ScalarMultBase(sb, s_bytes);

  Point h_neg_a;
  ScalarMult(h_neg_a, neg_a, h_reduced);

  // R' = [S]B + [h](-A) = [S]B - [h]A
  PointAdd(sb, h_neg_a);
  std::uint8_t check_r[32];
  PackPoint(check_r, sb);

  std::uint8_t diff = 0;
  for (int i = 0; i < 32; ++i) {
    diff |= static_cast<std::uint8_t>(check_r[i] ^ r_bytes[i]);
  }
  return diff == 0;
}

std::array<std::uint8_t, 32> Ed25519DerivePublicKey(std::span<const std::uint8_t, 32> seed) noexcept {
  Sha512Hasher hasher;
  hasher.Update(std::as_bytes(seed));
  auto az = hasher.Finalize();
  az[0] &= 248u;
  az[31] &= 127u;
  az[31] |= 64u;

  Point pk_pt;
  ScalarMultBase(pk_pt, az.data());
  std::array<std::uint8_t, 32> pk{};
  PackPoint(pk.data(), pk_pt);
  return pk;
}

std::array<std::uint8_t, 64> Ed25519SignRaw(std::span<const std::byte> message,
                                            std::span<const std::uint8_t, 32> seed) noexcept {
  Sha512Hasher hasher;
  hasher.Update(std::as_bytes(seed));
  auto az = hasher.Finalize();
  az[0] &= 248u;
  az[31] &= 127u;
  az[31] |= 64u;

  Point pk_pt;
  ScalarMultBase(pk_pt, az.data());
  std::uint8_t pk[32];
  PackPoint(pk, pk_pt);

  // r = H(prefix || M) mod L
  hasher.Reset();
  hasher.Update(std::as_bytes(std::span{az.data() + 32, 32}));
  hasher.Update(message);
  const auto r_digest = hasher.Finalize();
  std::uint8_t r_scalar[32];
  Reduce64(r_scalar, r_digest.data());

  // R = [r]B
  Point r_pt;
  ScalarMultBase(r_pt, r_scalar);
  std::array<std::uint8_t, 64> sig{};
  PackPoint(sig.data(), r_pt);

  // h = H(R || A || M) mod L
  hasher.Reset();
  hasher.Update(std::as_bytes(std::span{sig.data(), 32}));
  hasher.Update(std::as_bytes(std::span{pk, 32}));
  hasher.Update(message);
  const auto h_digest = hasher.Finalize();
  std::uint8_t h_scalar[32];
  Reduce64(h_scalar, h_digest.data());

  // S = (r + h * a) mod L
  std::int64_t x[64] = {};
  for (int i = 0; i < 32; ++i) x[i] = static_cast<std::int64_t>(r_scalar[i]);
  for (int i = 0; i < 32; ++i) {
    for (int j = 0; j < 32; ++j) {
      x[i + j] += static_cast<std::int64_t>(h_scalar[i]) * static_cast<std::int64_t>(az[j]);
    }
  }
  ModL(sig.data() + 32, x);
  return sig;
}

} // namespace detail

std::optional<Ed25519PublicKey> Ed25519PublicKey::FromBase64(std::string_view base64, std::string key_id) {
  const auto decoded = detail::Base64Decode(base64);
  if (!decoded || decoded->size() != 32) return std::nullopt;
  Ed25519PublicKey key;
  key.key_id = std::move(key_id);
  for (std::size_t i = 0; i < 32; ++i) {
    key.bytes[i] = static_cast<std::byte>((*decoded)[i]);
  }
  return key;
}

std::optional<Ed25519PublicKey> Ed25519PublicKey::FromHex(std::string_view hex, std::string key_id) {
  const auto decoded = detail::HexToBytes(hex);
  if (!decoded || decoded->size() != 32) return std::nullopt;
  Ed25519PublicKey key;
  key.key_id = std::move(key_id);
  for (std::size_t i = 0; i < 32; ++i) {
    key.bytes[i] = static_cast<std::byte>((*decoded)[i]);
  }
  return key;
}

std::string ComputeSha256Hex(std::span<const std::byte> data) {
  detail::Sha256Hasher hasher;
  hasher.Update(data);
  return hasher.FinalizeHex();
}

bool VerifyEd25519Signature(std::span<const std::byte> message, std::string_view signature_base64,
                            const Ed25519PublicKey& public_key) noexcept {
  const auto decoded = detail::Base64Decode(signature_base64);
  if (!decoded || decoded->size() != 64) return false;
  std::array<std::uint8_t, 64> sig{};
  std::memcpy(sig.data(), decoded->data(), 64);
  std::array<std::uint8_t, 32> pk{};
  std::memcpy(pk.data(), public_key.bytes.data(), 32);
  return detail::Ed25519VerifyRaw(message, sig, pk);
}

} // namespace huxerui::desktopupdater
