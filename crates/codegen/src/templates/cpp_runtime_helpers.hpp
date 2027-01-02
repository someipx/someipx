#ifndef SOMEIPX_CPP_CODEC_RUNTIME_DEFINED
#define SOMEIPX_CPP_CODEC_RUNTIME_DEFINED

namespace someipx {
namespace codec {

enum class CodecError : int32_t {
  Ok = 0,
  InvalidArgument = -1,
  BufferTooSmall = -2,
  Truncated = -3,
  TrailingBytes = -4,
  InvalidBool = -5,
  InvalidEnum = -6,
  InvalidUtf8 = -7,
  InvalidUtf16 = -8,
  InvalidBom = -9,
  MissingNull = -10,
  LengthOverflow = -11,
  BoundsExceeded = -12,
  InvalidUnionSelector = -13,
  InvalidTlvTag = -14,
  DuplicateTlvTag = -15,
  MissingTlvField = -16,
  OutOfMemory = -17,
};

constexpr const char* error_message(CodecError err) noexcept {
  switch (err) {
    case CodecError::Ok: return "ok";
    case CodecError::InvalidArgument: return "invalid argument";
    case CodecError::BufferTooSmall: return "output buffer too small";
    case CodecError::Truncated: return "truncated wire payload";
    case CodecError::TrailingBytes: return "unexpected trailing bytes";
    case CodecError::InvalidBool: return "invalid boolean byte (expected 0 or 1)";
    case CodecError::InvalidEnum: return "invalid enum discriminant";
    case CodecError::InvalidUtf8: return "invalid UTF-8 sequence";
    case CodecError::InvalidUtf16: return "invalid UTF-16 code unit or surrogate";
    case CodecError::InvalidBom: return "missing or invalid byte-order mark (BOM)";
    case CodecError::MissingNull: return "missing string NUL terminator";
    case CodecError::LengthOverflow: return "length field overflow";
    case CodecError::BoundsExceeded: return "element or bitfield bounds exceeded";
    case CodecError::InvalidUnionSelector: return "invalid union selector";
    case CodecError::InvalidTlvTag: return "invalid TLV wire type or tag";
    case CodecError::DuplicateTlvTag: return "duplicate TLV field tag";
    case CodecError::MissingTlvField: return "missing required TLV field";
    case CodecError::OutOfMemory: return "out of memory";
    default: return "unknown codec error";
  }
}

struct EncodeResult {
  CodecError error = CodecError::Ok;
  size_t bytes_written = 0U;

  constexpr bool ok() const noexcept { return error == CodecError::Ok; }
  constexpr explicit operator bool() const noexcept { return ok(); }
  constexpr CodecError status() const noexcept { return error; }
};

class EncodeVecResult {
 public:
  static EncodeVecResult success(std::vector<uint8_t> bytes) noexcept {
    return EncodeVecResult(CodecError::Ok, std::move(bytes));
  }
  static EncodeVecResult failure(CodecError err) noexcept {
    return EncodeVecResult(err == CodecError::Ok ? CodecError::InvalidArgument : err, {});
  }

  bool ok() const noexcept { return error_ == CodecError::Ok; }
  explicit operator bool() const noexcept { return ok(); }
  CodecError status() const noexcept { return error_; }
  size_t bytes_written() const noexcept { return bytes_.size(); }
  const uint8_t* data() const noexcept { return bytes_.data(); }
  size_t size() const noexcept { return bytes_.size(); }
  const std::vector<uint8_t>& bytes() const& noexcept { return bytes_; }
  std::vector<uint8_t>& bytes() & noexcept { return bytes_; }
  std::vector<uint8_t>&& take() && noexcept { return std::move(bytes_); }

 private:
  EncodeVecResult(CodecError err, std::vector<uint8_t> bytes) noexcept
      : error_(err), bytes_(std::move(bytes)) {}

  CodecError error_;
  std::vector<uint8_t> bytes_;
};

template <typename T>
class DecodeResult {
 public:
  static DecodeResult success(T val, size_t consumed) noexcept(
      std::is_nothrow_move_constructible_v<T>) {
    return DecodeResult(CodecError::Ok, consumed, std::move(val));
  }
  static DecodeResult failure(CodecError err, size_t consumed = 0U) noexcept {
    return DecodeResult(err == CodecError::Ok ? CodecError::InvalidArgument : err,
                        consumed, std::nullopt);
  }

  bool ok() const noexcept { return error_ == CodecError::Ok && value_.has_value(); }
  explicit operator bool() const noexcept { return ok(); }
  CodecError status() const noexcept { return error_; }
  size_t bytes_consumed() const noexcept { return bytes_consumed_; }

  T& get() & noexcept { return *value_; }
  const T& get() const& noexcept { return *value_; }
  T&& take() && noexcept { return std::move(*value_); }
  T& operator*() & noexcept { return *value_; }
  const T& operator*() const& noexcept { return *value_; }
  T* operator->() noexcept { return &(*value_); }
  const T* operator->() const noexcept { return &(*value_); }

 private:
  DecodeResult(CodecError err, size_t consumed, std::optional<T> val) noexcept(
      std::is_nothrow_move_constructible_v<T>)
      : error_(err), bytes_consumed_(consumed), value_(std::move(val)) {}

  CodecError error_;
  size_t bytes_consumed_;
  std::optional<T> value_;
};

template <typename T>
struct CodecTraits;

namespace detail {

enum class StrEnc : uint8_t {
  Utf8 = 0,
  Utf16Be = 1,
  Utf16Le = 2,
};

struct Writer {
  std::vector<uint8_t>* vec = nullptr;
  uint8_t* buf = nullptr;
  size_t cap = 0U;
  size_t pos = 0U;
};

struct Reader {
  const uint8_t* buf = nullptr;
  size_t len = 0U;
  size_t pos = 0U;
  size_t offset = 16U;
};

inline CodecError write_bytes(Writer& w, const uint8_t* src, size_t n) {
  if (n > std::numeric_limits<size_t>::max() - w.pos) return CodecError::LengthOverflow;
  if (w.vec != nullptr) {
    if (n > 0U) w.vec->insert(w.vec->end(), src, src + n);
  } else if (w.buf != nullptr) {
    if (w.pos + n > w.cap) return CodecError::BufferTooSmall;
    if (n > 0U) std::memcpy(w.buf + w.pos, src, n);
  }
  w.pos += n;
  return CodecError::Ok;
}

inline CodecError write_zeros(Writer& w, size_t n) {
  if (n > std::numeric_limits<size_t>::max() - w.pos) return CodecError::LengthOverflow;
  if (w.vec != nullptr) {
    if (n > 0U) w.vec->resize(w.vec->size() + n, 0U);
  } else if (w.buf != nullptr) {
    if (w.pos + n > w.cap) return CodecError::BufferTooSmall;
    if (n > 0U) std::memset(w.buf + w.pos, 0, n);
  }
  w.pos += n;
  return CodecError::Ok;
}

inline CodecError reserve(Writer& w, size_t width, size_t& out_off) {
  out_off = w.pos;
  return write_zeros(w, width);
}

inline CodecError align_writer(Writer& w, size_t alignment) {
  const size_t rem = (16U + w.pos) % alignment;
  return rem == 0U ? CodecError::Ok : write_zeros(w, alignment - rem);
}

inline CodecError write_u8(Writer& w, uint8_t v) { return write_bytes(w, &v, 1U); }

inline CodecError write_bool(Writer& w, bool v) { return write_u8(w, v ? 1U : 0U); }

inline void put_u16(uint8_t* p, uint16_t v, bool le) noexcept {
  if (le) {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
  } else {
    p[0] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[1] = static_cast<uint8_t>(v & 0xFFU);
  }
}

inline void put_u32(uint8_t* p, uint32_t v, bool le) noexcept {
  if (le) {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    p[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
  } else {
    p[0] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[3] = static_cast<uint8_t>(v & 0xFFU);
  }
}

inline void put_u64(uint8_t* p, uint64_t v, bool le) noexcept {
  if (le) {
    for (size_t i = 0U; i < 8U; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8U)) & 0xFFU);
  } else {
    for (size_t i = 0U; i < 8U; ++i) p[i] = static_cast<uint8_t>((v >> ((7U - i) * 8U)) & 0xFFU);
  }
}

inline CodecError write_u16(Writer& w, uint16_t v, bool le) {
  uint8_t b[2];
  put_u16(b, v, le);
  return write_bytes(w, b, 2U);
}

inline CodecError write_u32(Writer& w, uint32_t v, bool le) {
  uint8_t b[4];
  put_u32(b, v, le);
  return write_bytes(w, b, 4U);
}

inline CodecError write_u64(Writer& w, uint64_t v, bool le) {
  uint8_t b[8];
  put_u64(b, v, le);
  return write_bytes(w, b, 8U);
}

inline CodecError write_f32(Writer& w, const float& v, bool le) {
  uint32_t bits = 0U;
  std::memcpy(&bits, &v, 4U);
  return write_u32(w, bits, le);
}

inline CodecError write_f64(Writer& w, const double& v, bool le) {
  uint64_t bits = 0U;
  std::memcpy(&bits, &v, 8U);
  return write_u64(w, bits, le);
}

inline CodecError write_len_field(Writer& w, size_t width, bool le, size_t v) {
  if (width == 0U) return CodecError::Ok;
  if (width == 1U) {
    if (v > 0xFFU) return CodecError::LengthOverflow;
    return write_u8(w, static_cast<uint8_t>(v));
  }
  if (width == 2U) {
    if (v > 0xFFFFU) return CodecError::LengthOverflow;
    return write_u16(w, static_cast<uint16_t>(v), le);
  }
  if (width == 4U) {
    if (v > 0xFFFFFFFFUL) return CodecError::LengthOverflow;
    return write_u32(w, static_cast<uint32_t>(v), le);
  }
  return CodecError::InvalidArgument;
}

inline CodecError patch_len(Writer& w, size_t off, size_t width, bool le, size_t v) noexcept {
  if (width == 0U) return CodecError::Ok;
  uint8_t* dst = nullptr;
  if (w.vec != nullptr) {
    dst = w.vec->data() + off;
  } else if (w.buf != nullptr) {
    dst = w.buf + off;
  }
  if (width == 1U) {
    if (v > 0xFFU) return CodecError::LengthOverflow;
    if (dst != nullptr) dst[0] = static_cast<uint8_t>(v);
    return CodecError::Ok;
  }
  if (width == 2U) {
    if (v > 0xFFFFU) return CodecError::LengthOverflow;
    if (dst != nullptr) put_u16(dst, static_cast<uint16_t>(v), le);
    return CodecError::Ok;
  }
  if (width == 4U) {
    if (v > 0xFFFFFFFFUL) return CodecError::LengthOverflow;
    if (dst != nullptr) put_u32(dst, static_cast<uint32_t>(v), le);
    return CodecError::Ok;
  }
  return CodecError::InvalidArgument;
}

inline CodecError utf8_next(const uint8_t* s, size_t len, size_t& idx, uint32_t& cp) noexcept {
  const size_t i = idx;
  if (i >= len) return CodecError::InvalidUtf8;
  const uint8_t b0 = s[i];
  if (b0 < 0x80U) {
    cp = b0;
    idx = i + 1U;
    return CodecError::Ok;
  }
  if ((b0 & 0xE0U) == 0xC0U) {
    if (i + 1U >= len) return CodecError::InvalidUtf8;
    const uint8_t b1 = s[i + 1U];
    if ((b1 & 0xC0U) != 0x80U) return CodecError::InvalidUtf8;
    const uint32_t v = (static_cast<uint32_t>(b0 & 0x1FU) << 6U) | static_cast<uint32_t>(b1 & 0x3FU);
    if (v < 0x80U) return CodecError::InvalidUtf8;
    cp = v;
    idx = i + 2U;
    return CodecError::Ok;
  }
  if ((b0 & 0xF0U) == 0xE0U) {
    if (i + 2U >= len) return CodecError::InvalidUtf8;
    const uint8_t b1 = s[i + 1U];
    const uint8_t b2 = s[i + 2U];
    if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) return CodecError::InvalidUtf8;
    const uint32_t v = (static_cast<uint32_t>(b0 & 0x0FU) << 12U) |
                       (static_cast<uint32_t>(b1 & 0x3FU) << 6U) |
                       static_cast<uint32_t>(b2 & 0x3FU);
    if (v < 0x800U || (v >= 0xD800U && v <= 0xDFFFU)) return CodecError::InvalidUtf8;
    cp = v;
    idx = i + 3U;
    return CodecError::Ok;
  }
  if ((b0 & 0xF8U) == 0xF0U) {
    if (i + 3U >= len) return CodecError::InvalidUtf8;
    const uint8_t b1 = s[i + 1U];
    const uint8_t b2 = s[i + 2U];
    const uint8_t b3 = s[i + 3U];
    if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) {
      return CodecError::InvalidUtf8;
    }
    const uint32_t v = (static_cast<uint32_t>(b0 & 0x07U) << 18U) |
                       (static_cast<uint32_t>(b1 & 0x3FU) << 12U) |
                       (static_cast<uint32_t>(b2 & 0x3FU) << 6U) |
                       static_cast<uint32_t>(b3 & 0x3FU);
    if (v < 0x10000U || v > 0x10FFFFU) return CodecError::InvalidUtf8;
    cp = v;
    idx = i + 4U;
    return CodecError::Ok;
  }
  return CodecError::InvalidUtf8;
}

inline void append_utf8_cp(std::string& dst, uint32_t cp) {
  if (cp < 0x80U) {
    dst.push_back(static_cast<char>(cp));
  } else if (cp < 0x800U) {
    dst.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
    dst.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else if (cp < 0x10000U) {
    dst.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
    dst.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
    dst.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else {
    dst.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
    dst.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
    dst.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
    dst.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  }
}

inline CodecError write_str_body(Writer& w, const uint8_t* us, size_t slen, StrEnc enc,
                                 bool null_term, bool bom) {
  if (enc == StrEnc::Utf8) {
    size_t i = 0U;
    while (i < slen) {
      uint32_t cp = 0U;
      const CodecError rc = utf8_next(us, slen, i, cp);
      if (rc != CodecError::Ok) return rc;
      if (cp == 0U) return CodecError::InvalidUtf8;
    }
    if (bom) {
      const uint8_t b[3] = {0xEFU, 0xBBU, 0xBFU};
      const CodecError rc = write_bytes(w, b, 3U);
      if (rc != CodecError::Ok) return rc;
    }
    CodecError rc = write_bytes(w, us, slen);
    if (rc != CodecError::Ok) return rc;
    if (null_term) {
      rc = write_u8(w, 0U);
      if (rc != CodecError::Ok) return rc;
    }
    return CodecError::Ok;
  }

  const bool le = (enc == StrEnc::Utf16Le);
  size_t check = 0U;
  while (check < slen) {
    uint32_t cp = 0U;
    const CodecError rc = utf8_next(us, slen, check, cp);
    if (rc != CodecError::Ok) return rc;
    if (cp == 0U) return CodecError::InvalidUtf16;
  }
  if (bom) {
    const CodecError rc = write_u16(w, 0xFEFFU, le);
    if (rc != CodecError::Ok) return rc;
  }
  size_t i = 0U;
  while (i < slen) {
    uint32_t cp = 0U;
    const CodecError rc = utf8_next(us, slen, i, cp);
    if (rc != CodecError::Ok) return rc;
    if (cp <= 0xFFFFU) {
      const CodecError wrc = write_u16(w, static_cast<uint16_t>(cp), le);
      if (wrc != CodecError::Ok) return wrc;
    } else {
      const uint32_t u = cp - 0x10000U;
      CodecError wrc = write_u16(w, static_cast<uint16_t>(0xD800U + (u >> 10U)), le);
      if (wrc != CodecError::Ok) return wrc;
      wrc = write_u16(w, static_cast<uint16_t>(0xDC00U + (u & 0x3FFU)), le);
      if (wrc != CodecError::Ok) return wrc;
    }
  }
  if (null_term) {
    const CodecError rc = write_u16(w, 0U, le);
    if (rc != CodecError::Ok) return rc;
  }
  return CodecError::Ok;
}

inline CodecError write_fixed_str(Writer& w, const std::string& s, size_t fixed_len, StrEnc enc,
                                  bool null_term, bool bom) {
  const size_t unit = (enc == StrEnc::Utf8) ? 1U : 2U;
  const size_t overhead = (null_term ? unit : 0U) + (bom ? (unit == 1U ? 3U : 2U) : 0U);
  if (fixed_len < overhead || fixed_len % unit != 0U) return CodecError::InvalidArgument;
  const auto* us = reinterpret_cast<const uint8_t*>(s.data());
  const size_t slen = s.size();
  size_t room = fixed_len - overhead;
  size_t end = 0U;
  size_t idx = 0U;
  bool fitting = true;
  while (idx < slen) {
    const size_t prev = idx;
    uint32_t cp = 0U;
    const CodecError rc = utf8_next(us, slen, idx, cp);
    if (rc != CodecError::Ok) return rc;
    if (cp == 0U) return enc == StrEnc::Utf8 ? CodecError::InvalidUtf8 : CodecError::InvalidUtf16;
    if (fitting) {
      const size_t bytes = (unit == 1U) ? (idx - prev) : (cp <= 0xFFFFU ? 2U : 4U);
      if (bytes > room) {
        fitting = false;
      } else {
        room -= bytes;
        end = idx;
      }
    }
  }
  const size_t start = w.pos;
  const CodecError rc = write_str_body(w, us, end, enc, null_term, bom);
  if (rc != CodecError::Ok) return rc;
  const size_t written = w.pos - start;
  if (written > fixed_len) return CodecError::LengthOverflow;
  return write_zeros(w, fixed_len - written);
}

inline CodecError write_dyn_str(Writer& w, const std::string& s, size_t lw, bool len_le, StrEnc enc,
                                bool null_term, bool bom) {
  size_t p_off = 0U;
  CodecError rc = reserve(w, lw, p_off);
  if (rc != CodecError::Ok) return rc;
  const size_t body_start = w.pos;
  rc = write_str_body(w, reinterpret_cast<const uint8_t*>(s.data()), s.size(), enc, null_term, bom);
  if (rc != CodecError::Ok) return rc;
  return patch_len(w, p_off, lw, len_le, w.pos - body_start);
}

inline CodecError read_bytes(Reader& r, size_t n, const uint8_t*& out_ptr) noexcept {
  if (n > r.len - r.pos) return CodecError::Truncated;
  out_ptr = r.buf + r.pos;
  r.pos += n;
  return CodecError::Ok;
}

inline CodecError align_reader(Reader& r, size_t alignment) noexcept {
  const size_t rem = (r.offset + r.pos) % alignment;
  if (rem == 0U) return CodecError::Ok;
  const uint8_t* pad = nullptr;
  return read_bytes(r, alignment - rem, pad);
}

inline CodecError read_u8(Reader& r, uint8_t& out) noexcept {
  const uint8_t* p = nullptr;
  const CodecError rc = read_bytes(r, 1U, p);
  if (rc != CodecError::Ok) return rc;
  out = p[0];
  return CodecError::Ok;
}

inline CodecError read_bool(Reader& r, bool& out) noexcept {
  uint8_t v = 0U;
  const CodecError rc = read_u8(r, v);
  if (rc != CodecError::Ok) return rc;
  if (v == 0U) {
    out = false;
    return CodecError::Ok;
  }
  if (v == 1U) {
    out = true;
    return CodecError::Ok;
  }
  return CodecError::InvalidBool;
}

inline uint16_t get_u16(const uint8_t* p, bool le) noexcept {
  return le ? static_cast<uint16_t>(static_cast<uint16_t>(p[0]) |
                                    (static_cast<uint16_t>(p[1]) << 8U))
            : static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8U) |
                                    static_cast<uint16_t>(p[1]));
}

inline uint32_t get_u32(const uint8_t* p, bool le) noexcept {
  return le ? (static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8U) |
               (static_cast<uint32_t>(p[2]) << 16U) | (static_cast<uint32_t>(p[3]) << 24U))
            : ((static_cast<uint32_t>(p[0]) << 24U) | (static_cast<uint32_t>(p[1]) << 16U) |
               (static_cast<uint32_t>(p[2]) << 8U) | static_cast<uint32_t>(p[3]));
}

inline uint64_t get_u64(const uint8_t* p, bool le) noexcept {
  uint64_t v = 0ULL;
  if (le) {
    for (size_t i = 0U; i < 8U; ++i) v |= static_cast<uint64_t>(p[i]) << (i * 8U);
  } else {
    for (size_t i = 0U; i < 8U; ++i) v |= static_cast<uint64_t>(p[i]) << ((7U - i) * 8U);
  }
  return v;
}

inline CodecError read_u16(Reader& r, bool le, uint16_t& out) noexcept {
  const uint8_t* p = nullptr;
  const CodecError rc = read_bytes(r, 2U, p);
  if (rc != CodecError::Ok) return rc;
  out = get_u16(p, le);
  return CodecError::Ok;
}

inline CodecError read_u32(Reader& r, bool le, uint32_t& out) noexcept {
  const uint8_t* p = nullptr;
  const CodecError rc = read_bytes(r, 4U, p);
  if (rc != CodecError::Ok) return rc;
  out = get_u32(p, le);
  return CodecError::Ok;
}

inline CodecError read_u64(Reader& r, bool le, uint64_t& out) noexcept {
  const uint8_t* p = nullptr;
  const CodecError rc = read_bytes(r, 8U, p);
  if (rc != CodecError::Ok) return rc;
  out = get_u64(p, le);
  return CodecError::Ok;
}

inline CodecError read_f32(Reader& r, bool le, float& out) noexcept {
  uint32_t bits = 0U;
  const CodecError rc = read_u32(r, le, bits);
  if (rc != CodecError::Ok) return rc;
  std::memcpy(&out, &bits, 4U);
  return CodecError::Ok;
}

inline CodecError read_f64(Reader& r, bool le, double& out) noexcept {
  uint64_t bits = 0U;
  const CodecError rc = read_u64(r, le, bits);
  if (rc != CodecError::Ok) return rc;
  std::memcpy(&out, &bits, 8U);
  return CodecError::Ok;
}

inline CodecError read_len_field(Reader& r, size_t width, bool le, size_t& out) noexcept {
  if (width == 0U) {
    out = r.len - r.pos;
    return CodecError::Ok;
  }
  if (width == 1U) {
    uint8_t v = 0U;
    const CodecError rc = read_u8(r, v);
    if (rc == CodecError::Ok) out = v;
    return rc;
  }
  if (width == 2U) {
    uint16_t v = 0U;
    const CodecError rc = read_u16(r, le, v);
    if (rc == CodecError::Ok) out = v;
    return rc;
  }
  if (width == 4U) {
    uint32_t v = 0U;
    const CodecError rc = read_u32(r, le, v);
    if (rc != CodecError::Ok) return rc;
    if (static_cast<uint64_t>(v) > static_cast<uint64_t>(std::numeric_limits<size_t>::max())) {
      return CodecError::LengthOverflow;
    }
    out = static_cast<size_t>(v);
    return CodecError::Ok;
  }
  return CodecError::InvalidArgument;
}

inline size_t tlv_width(uint8_t wire_type, size_t configured) noexcept {
  return wire_type == 4U ? configured : (static_cast<size_t>(1U) << (wire_type - 5U));
}

inline CodecError skip_tlv(Reader& r, uint8_t wire_type, size_t configured) noexcept {
  size_t skip = 0U;
  CodecError rc = CodecError::Ok;
  switch (wire_type) {
    case 0U: skip = 1U; break;
    case 1U: skip = 2U; break;
    case 2U: skip = 4U; break;
    case 3U: skip = 8U; break;
    case 4U:
    case 5U:
    case 6U:
    case 7U:
      rc = read_len_field(r, tlv_width(wire_type, configured), false, skip);
      break;
    default:
      return CodecError::InvalidTlvTag;
  }
  if (rc != CodecError::Ok) return rc;
  const uint8_t* unused = nullptr;
  return read_bytes(r, skip, unused);
}

inline CodecError read_str_body(Reader& r, size_t byte_len, StrEnc enc, bool null_term, bool bom,
                                bool fixed, std::string& out_str) {
  const uint8_t* raw = nullptr;
  CodecError rc = read_bytes(r, byte_len, raw);
  if (rc != CodecError::Ok) return rc;
  size_t rem = byte_len;
  if (bom) {
    if (enc == StrEnc::Utf8) {
      if (rem < 3U || raw[0] != 0xEFU || raw[1] != 0xBBU || raw[2] != 0xBFU) {
        return CodecError::InvalidBom;
      }
      raw += 3U;
      rem -= 3U;
    } else if (enc == StrEnc::Utf16Be) {
      if (rem < 2U || raw[0] != 0xFEU || raw[1] != 0xFFU) return CodecError::InvalidBom;
      raw += 2U;
      rem -= 2U;
    } else {
      if (rem < 2U || raw[0] != 0xFFU || raw[1] != 0xFEU) return CodecError::InvalidBom;
      raw += 2U;
      rem -= 2U;
    }
  }
  if (enc == StrEnc::Utf8) {
    size_t content_len = rem;
    if (null_term) {
      size_t nul = 0U;
      while (nul < rem && raw[nul] != 0U) ++nul;
      if (nul == rem) return CodecError::MissingNull;
      if (!fixed && nul + 1U != rem) return CodecError::TrailingBytes;
      content_len = nul;
    } else if (fixed) {
      while (content_len > 0U && raw[content_len - 1U] == 0U) --content_len;
    }
    size_t i = 0U;
    while (i < content_len) {
      uint32_t cp = 0U;
      rc = utf8_next(raw, content_len, i, cp);
      if (rc != CodecError::Ok) return rc;
      if (cp == 0U) return CodecError::InvalidUtf8;
    }
    out_str.assign(reinterpret_cast<const char*>(raw), content_len);
    return CodecError::Ok;
  }

  // PRS_SOMEIP_00086: ignore any unpaired trailing byte in UTF-16 string fields.
  const bool le = (enc == StrEnc::Utf16Le);
  const size_t units = rem / 2U;
  size_t content_units = units;
  if (null_term) {
    size_t nul = 0U;
    while (nul < units && get_u16(raw + nul * 2U, le) != 0U) ++nul;
    if (nul == units) return CodecError::MissingNull;
    if (!fixed && nul + 1U != units) return CodecError::TrailingBytes;
    content_units = nul;
  } else if (fixed) {
    while (content_units > 0U && get_u16(raw + (content_units - 1U) * 2U, le) == 0U) {
      --content_units;
    }
  }
  std::string decoded;
  decoded.reserve(content_units);
  for (size_t i = 0U; i < content_units; ++i) {
    const uint16_t u1 = get_u16(raw + i * 2U, le);
    if (u1 == 0U) return CodecError::InvalidUtf16;
    uint32_t cp = 0U;
    if (u1 >= 0xD800U && u1 <= 0xDBFFU) {
      if (i + 1U >= content_units) return CodecError::InvalidUtf16;
      const uint16_t u2 = get_u16(raw + (i + 1U) * 2U, le);
      if (u2 < 0xDC00U || u2 > 0xDFFFU) return CodecError::InvalidUtf16;
      cp = 0x10000U + ((static_cast<uint32_t>(u1 - 0xD800U) << 10U) |
                       static_cast<uint32_t>(u2 - 0xDC00U));
      ++i;
    } else if (u1 >= 0xDC00U && u1 <= 0xDFFFU) {
      return CodecError::InvalidUtf16;
    } else {
      cp = u1;
    }
    append_utf8_cp(decoded, cp);
  }
  out_str = std::move(decoded);
  return CodecError::Ok;
}

inline CodecError read_fixed_str(Reader& r, size_t fixed_len, StrEnc enc, bool null_term, bool bom,
                                 std::string& out_str) {
  const size_t avail = r.len - r.pos;
  if (fixed_len > avail) {
    if (!null_term) return CodecError::Truncated;
    fixed_len = avail;
  }
  return read_str_body(r, fixed_len, enc, null_term, bom, true, out_str);
}

inline CodecError read_dyn_str(Reader& r, size_t lw, bool len_le, StrEnc enc, bool null_term,
                               bool bom, std::string& out_str) {
  size_t blen = 0U;
  const CodecError rc = read_len_field(r, lw, len_le, blen);
  if (rc != CodecError::Ok) return rc;
  return read_str_body(r, blen, enc, null_term, bom, false, out_str);
}

}  // namespace detail

inline CodecError utf8_to_utf16(std::string_view utf8, std::u16string& out) {
  out.clear();
  const auto* us = reinterpret_cast<const uint8_t*>(utf8.data());
  const size_t slen = utf8.size();
  size_t i = 0U;
  while (i < slen) {
    uint32_t cp = 0U;
    const CodecError rc = detail::utf8_next(us, slen, i, cp);
    if (rc != CodecError::Ok) return rc;
    if (cp <= 0xFFFFU) {
      out.push_back(static_cast<char16_t>(cp));
    } else {
      const uint32_t u = cp - 0x10000U;
      out.push_back(static_cast<char16_t>(0xD800U + (u >> 10U)));
      out.push_back(static_cast<char16_t>(0xDC00U + (u & 0x3FFU)));
    }
  }
  return CodecError::Ok;
}

inline CodecError utf16_to_utf8(std::u16string_view utf16, std::string& out) {
  out.clear();
  for (size_t i = 0U; i < utf16.size(); ++i) {
    const uint16_t u1 = static_cast<uint16_t>(utf16[i]);
    uint32_t cp = 0U;
    if (u1 >= 0xD800U && u1 <= 0xDBFFU) {
      if (i + 1U >= utf16.size()) return CodecError::InvalidUtf16;
      const uint16_t u2 = static_cast<uint16_t>(utf16[i + 1U]);
      if (u2 < 0xDC00U || u2 > 0xDFFFU) return CodecError::InvalidUtf16;
      cp = 0x10000U + ((static_cast<uint32_t>(u1 - 0xD800U) << 10U) |
                       static_cast<uint32_t>(u2 - 0xDC00U));
      ++i;
    } else if (u1 >= 0xDC00U && u1 <= 0xDFFFU) {
      return CodecError::InvalidUtf16;
    } else {
      cp = u1;
    }
    detail::append_utf8_cp(out, cp);
  }
  return CodecError::Ok;
}

}  // namespace codec
}  // namespace someipx

#endif  // SOMEIPX_CPP_CODEC_RUNTIME_DEFINED

