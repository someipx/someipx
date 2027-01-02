#if defined(__GNUC__) || defined(__clang__)
#define SX_CODEC_HELPER static inline __attribute__((unused))
#else
#define SX_CODEC_HELPER static inline
#endif

typedef enum {
    SX_ENC_UTF8 = 0,
    SX_ENC_UTF16BE = 1,
    SX_ENC_UTF16LE = 2
} sx_str_enc;

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t pos;
} sx_wbuf;

typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    size_t offset;
} sx_rbuf;

SX_CODEC_HELPER sx_codec_result sx_w_bytes(sx_wbuf *w, const uint8_t *src, size_t n) {
    if (n > SIZE_MAX - w->pos) return SX_CODEC_LENGTH_OVERFLOW;
    if (w->buf != NULL) {
        if (w->pos + n > w->cap) return SX_CODEC_BUFFER_TOO_SMALL;
        if (n > 0) memcpy(w->buf + w->pos, src, n);
    }
    w->pos += n;
    return SX_CODEC_OK;
}

SX_CODEC_HELPER sx_codec_result sx_w_zeros(sx_wbuf *w, size_t n) {
    if (n > SIZE_MAX - w->pos) return SX_CODEC_LENGTH_OVERFLOW;
    if (w->buf != NULL) {
        if (w->pos + n > w->cap) return SX_CODEC_BUFFER_TOO_SMALL;
        if (n > 0) memset(w->buf + w->pos, 0, n);
    }
    w->pos += n;
    return SX_CODEC_OK;
}

SX_CODEC_HELPER sx_codec_result sx_w_reserve(sx_wbuf *w, size_t width, size_t *out_off) {
    *out_off = w->pos;
    return sx_w_zeros(w, width);
}

SX_CODEC_HELPER sx_codec_result sx_w_u8(sx_wbuf *w, uint8_t v) {
    return sx_w_bytes(w, &v, 1U);
}

SX_CODEC_HELPER sx_codec_result sx_w_bool(sx_wbuf *w, bool v) {
    return sx_w_u8(w, v ? 1U : 0U);
}

SX_CODEC_HELPER void sx_put_u16(uint8_t *p, uint16_t v, bool le) {
    if (le) { p[0] = (uint8_t)(v & 0xFFU); p[1] = (uint8_t)((v >> 8) & 0xFFU); }
    else { p[0] = (uint8_t)((v >> 8) & 0xFFU); p[1] = (uint8_t)(v & 0xFFU); }
}

SX_CODEC_HELPER void sx_put_u32(uint8_t *p, uint32_t v, bool le) {
    if (le) {
        p[0] = (uint8_t)(v & 0xFFU); p[1] = (uint8_t)((v >> 8) & 0xFFU);
        p[2] = (uint8_t)((v >> 16) & 0xFFU); p[3] = (uint8_t)((v >> 24) & 0xFFU);
    } else {
        p[0] = (uint8_t)((v >> 24) & 0xFFU); p[1] = (uint8_t)((v >> 16) & 0xFFU);
        p[2] = (uint8_t)((v >> 8) & 0xFFU); p[3] = (uint8_t)(v & 0xFFU);
    }
}

SX_CODEC_HELPER void sx_put_u64(uint8_t *p, uint64_t v, bool le) {
    if (le) {
        for (size_t i = 0; i < 8U; ++i) p[i] = (uint8_t)((v >> (i * 8U)) & 0xFFU);
    } else {
        for (size_t i = 0; i < 8U; ++i) p[i] = (uint8_t)((v >> ((7U - i) * 8U)) & 0xFFU);
    }
}

SX_CODEC_HELPER sx_codec_result sx_w_u16(sx_wbuf *w, uint16_t v, bool le) {
    uint8_t b[2]; sx_put_u16(b, v, le); return sx_w_bytes(w, b, 2U);
}

SX_CODEC_HELPER sx_codec_result sx_w_u32(sx_wbuf *w, uint32_t v, bool le) {
    uint8_t b[4]; sx_put_u32(b, v, le); return sx_w_bytes(w, b, 4U);
}

SX_CODEC_HELPER sx_codec_result sx_w_u64(sx_wbuf *w, uint64_t v, bool le) {
    uint8_t b[8]; sx_put_u64(b, v, le); return sx_w_bytes(w, b, 8U);
}

SX_CODEC_HELPER sx_codec_result sx_w_f32(sx_wbuf *w, float v, bool le) {
    uint32_t bits = 0; memcpy(&bits, &v, 4U); return sx_w_u32(w, bits, le);
}

SX_CODEC_HELPER sx_codec_result sx_w_f64(sx_wbuf *w, double v, bool le) {
    uint64_t bits = 0; memcpy(&bits, &v, 8U); return sx_w_u64(w, bits, le);
}

SX_CODEC_HELPER sx_codec_result sx_w_len_field(sx_wbuf *w, size_t width, bool le, size_t v) {
    if (width == 0U) return SX_CODEC_OK;
    if (width == 1U) { if (v > 0xFFU) return SX_CODEC_LENGTH_OVERFLOW; return sx_w_u8(w, (uint8_t)v); }
    if (width == 2U) { if (v > 0xFFFFU) return SX_CODEC_LENGTH_OVERFLOW; return sx_w_u16(w, (uint16_t)v, le); }
    if (width == 4U) { if (v > 0xFFFFFFFFUL) return SX_CODEC_LENGTH_OVERFLOW; return sx_w_u32(w, (uint32_t)v, le); }
    return SX_CODEC_INVALID_ARGUMENT;
}

SX_CODEC_HELPER sx_codec_result sx_w_patch_len(sx_wbuf *w, size_t off, size_t width, bool le, size_t v) {
    if (width == 0U) return SX_CODEC_OK;
    if (width == 1U) {
        if (v > 0xFFU) return SX_CODEC_LENGTH_OVERFLOW;
        if (w->buf != NULL) w->buf[off] = (uint8_t)v;
        return SX_CODEC_OK;
    }
    if (width == 2U) {
        if (v > 0xFFFFU) return SX_CODEC_LENGTH_OVERFLOW;
        if (w->buf != NULL) sx_put_u16(w->buf + off, (uint16_t)v, le);
        return SX_CODEC_OK;
    }
    if (width == 4U) {
        if (v > 0xFFFFFFFFUL) return SX_CODEC_LENGTH_OVERFLOW;
        if (w->buf != NULL) sx_put_u32(w->buf + off, (uint32_t)v, le);
        return SX_CODEC_OK;
    }
    return SX_CODEC_INVALID_ARGUMENT;
}

SX_CODEC_HELPER sx_codec_result sx_utf8_next(const uint8_t *s, size_t len, size_t *idx, uint32_t *cp) {
    size_t i = *idx;
    if (i >= len) return SX_CODEC_INVALID_UTF8;
    uint8_t b0 = s[i];
    if (b0 < 0x80U) { *cp = b0; *idx = i + 1U; return SX_CODEC_OK; }
    if ((b0 & 0xE0U) == 0xC0U) {
        if (i + 1U >= len) return SX_CODEC_INVALID_UTF8;
        uint8_t b1 = s[i + 1U];
        if ((b1 & 0xC0U) != 0x80U) return SX_CODEC_INVALID_UTF8;
        uint32_t v = ((uint32_t)(b0 & 0x1FU) << 6) | (uint32_t)(b1 & 0x3FU);
        if (v < 0x80U) return SX_CODEC_INVALID_UTF8;
        *cp = v; *idx = i + 2U; return SX_CODEC_OK;
    }
    if ((b0 & 0xF0U) == 0xE0U) {
        if (i + 2U >= len) return SX_CODEC_INVALID_UTF8;
        uint8_t b1 = s[i + 1U], b2 = s[i + 2U];
        if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) return SX_CODEC_INVALID_UTF8;
        uint32_t v = ((uint32_t)(b0 & 0x0FU) << 12) | ((uint32_t)(b1 & 0x3FU) << 6) | (uint32_t)(b2 & 0x3FU);
        if (v < 0x800U || (v >= 0xD800U && v <= 0xDFFFU)) return SX_CODEC_INVALID_UTF8;
        *cp = v; *idx = i + 3U; return SX_CODEC_OK;
    }
    if ((b0 & 0xF8U) == 0xF0U) {
        if (i + 3U >= len) return SX_CODEC_INVALID_UTF8;
        uint8_t b1 = s[i + 1U], b2 = s[i + 2U], b3 = s[i + 3U];
        if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) return SX_CODEC_INVALID_UTF8;
        uint32_t v = ((uint32_t)(b0 & 0x07U) << 18) | ((uint32_t)(b1 & 0x3FU) << 12) | ((uint32_t)(b2 & 0x3FU) << 6) | (uint32_t)(b3 & 0x3FU);
        if (v < 0x10000U || v > 0x10FFFFU) return SX_CODEC_INVALID_UTF8;
        *cp = v; *idx = i + 4U; return SX_CODEC_OK;
    }
    return SX_CODEC_INVALID_UTF8;
}

SX_CODEC_HELPER sx_codec_result sx_w_str_body(sx_wbuf *w, const char *s, size_t slen, sx_str_enc enc, bool null_term, bool bom) {
    if (s == NULL) return SX_CODEC_INVALID_ARGUMENT;
    const uint8_t *us = (const uint8_t *)s;
    if (enc == SX_ENC_UTF8) {
        size_t i = 0;
        while (i < slen) { uint32_t cp = 0; sx_codec_result rc = sx_utf8_next(us, slen, &i, &cp); if (rc != SX_CODEC_OK) return rc; }
        if (bom) { const uint8_t b[3] = {0xEFU, 0xBBU, 0xBFU}; sx_codec_result rc = sx_w_bytes(w, b, 3U); if (rc != SX_CODEC_OK) return rc; }
        sx_codec_result rc = sx_w_bytes(w, us, slen); if (rc != SX_CODEC_OK) return rc;
        if (null_term) { rc = sx_w_u8(w, 0U); if (rc != SX_CODEC_OK) return rc; }
        return SX_CODEC_OK;
    }
    bool le = (enc == SX_ENC_UTF16LE);
    if (bom) { sx_codec_result rc = sx_w_u16(w, 0xFEFFU, le); if (rc != SX_CODEC_OK) return rc; }
    size_t i = 0;
    while (i < slen) {
        uint32_t cp = 0;
        sx_codec_result rc = sx_utf8_next(us, slen, &i, &cp);
        if (rc != SX_CODEC_OK) return rc;
        if (cp <= 0xFFFFU) {
            rc = sx_w_u16(w, (uint16_t)cp, le);
            if (rc != SX_CODEC_OK) return rc;
        } else {
            uint32_t u = cp - 0x10000U;
            rc = sx_w_u16(w, (uint16_t)(0xD800U + (u >> 10)), le);
            if (rc != SX_CODEC_OK) return rc;
            rc = sx_w_u16(w, (uint16_t)(0xDC00U + (u & 0x3FFU)), le);
            if (rc != SX_CODEC_OK) return rc;
        }
    }
    if (null_term) { sx_codec_result rc = sx_w_u16(w, 0U, le); if (rc != SX_CODEC_OK) return rc; }
    return SX_CODEC_OK;
}

SX_CODEC_HELPER sx_codec_result sx_w_fixed_str(sx_wbuf *w, const char *s, size_t fixed_len, sx_str_enc enc, bool null_term, bool bom) {
    if (s == NULL) return SX_CODEC_INVALID_ARGUMENT;
    size_t unit = enc == SX_ENC_UTF8 ? 1U : 2U;
    size_t overhead = (null_term ? unit : 0U) + (bom ? (unit == 1U ? 3U : 2U) : 0U);
    if (fixed_len < overhead || fixed_len % unit != 0) return SX_CODEC_INVALID_ARGUMENT;
    size_t room = fixed_len - overhead, end = 0, slen = strlen(s);
    while (end < slen) {
        uint32_t cp; size_t next = end;
        sx_codec_result rc = sx_utf8_next((const uint8_t *)s, slen, &next, &cp);
        if (rc != SX_CODEC_OK) return rc;
        size_t bytes = unit == 1U ? next - end : (cp <= 0xFFFFU ? 2U : 4U);
        if (bytes > room) break;
        room -= bytes; end = next;
    }
    size_t start = w->pos;
    sx_codec_result rc = sx_w_str_body(w, s, end, enc, null_term, bom);
    if (rc != SX_CODEC_OK) return rc;
    size_t written = w->pos - start;
    if (written > fixed_len) return SX_CODEC_LENGTH_OVERFLOW;
    return sx_w_zeros(w, fixed_len - written);
}

SX_CODEC_HELPER sx_codec_result sx_w_dyn_str(sx_wbuf *w, const char *s, size_t lw, bool len_le, sx_str_enc enc, bool null_term, bool bom) {
    size_t p_off = 0;
    sx_codec_result rc = sx_w_reserve(w, lw, &p_off);
    if (rc != SX_CODEC_OK) return rc;
    size_t body_start = w->pos;
    if (s == NULL) return SX_CODEC_INVALID_ARGUMENT;
    rc = sx_w_str_body(w, s, strlen(s), enc, null_term, bom);
    if (rc != SX_CODEC_OK) return rc;
    return sx_w_patch_len(w, p_off, lw, len_le, w->pos - body_start);
}

SX_CODEC_HELPER sx_codec_result sx_r_bytes(sx_rbuf *r, size_t n, const uint8_t **out_ptr) {
    if (n > r->len - r->pos) return SX_CODEC_TRUNCATED;
    *out_ptr = r->buf + r->pos;
    r->pos += n;
    return SX_CODEC_OK;
}

SX_CODEC_HELPER sx_codec_result sx_r_u8(sx_rbuf *r, uint8_t *out) {
    const uint8_t *p = NULL; sx_codec_result rc = sx_r_bytes(r, 1U, &p);
    if (rc != SX_CODEC_OK) return rc;
    *out = p[0]; return SX_CODEC_OK;
}

SX_CODEC_HELPER sx_codec_result sx_r_bool(sx_rbuf *r, bool *out) {
    uint8_t v = 0; sx_codec_result rc = sx_r_u8(r, &v);
    if (rc != SX_CODEC_OK) return rc;
    if (v == 0U) { *out = false; return SX_CODEC_OK; }
    if (v == 1U) { *out = true; return SX_CODEC_OK; }
    return SX_CODEC_INVALID_BOOL;
}

SX_CODEC_HELPER uint16_t sx_get_u16(const uint8_t *p, bool le) {
    return le ? (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8))
              : (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

SX_CODEC_HELPER uint32_t sx_get_u32(const uint8_t *p, bool le) {
    return le ? ((uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24))
              : (((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3]);
}

SX_CODEC_HELPER uint64_t sx_get_u64(const uint8_t *p, bool le) {
    uint64_t v = 0;
    if (le) { for (size_t i = 0; i < 8U; ++i) v |= ((uint64_t)p[i]) << (i * 8U); }
    else { for (size_t i = 0; i < 8U; ++i) v |= ((uint64_t)p[i]) << ((7U - i) * 8U); }
    return v;
}

SX_CODEC_HELPER sx_codec_result sx_r_u16(sx_rbuf *r, bool le, uint16_t *out) {
    const uint8_t *p = NULL; sx_codec_result rc = sx_r_bytes(r, 2U, &p);
    if (rc != SX_CODEC_OK) return rc;
    *out = sx_get_u16(p, le); return SX_CODEC_OK;
}

SX_CODEC_HELPER sx_codec_result sx_r_u32(sx_rbuf *r, bool le, uint32_t *out) {
    const uint8_t *p = NULL; sx_codec_result rc = sx_r_bytes(r, 4U, &p);
    if (rc != SX_CODEC_OK) return rc;
    *out = sx_get_u32(p, le); return SX_CODEC_OK;
}

SX_CODEC_HELPER sx_codec_result sx_r_u64(sx_rbuf *r, bool le, uint64_t *out) {
    const uint8_t *p = NULL; sx_codec_result rc = sx_r_bytes(r, 8U, &p);
    if (rc != SX_CODEC_OK) return rc;
    *out = sx_get_u64(p, le); return SX_CODEC_OK;
}

SX_CODEC_HELPER sx_codec_result sx_r_f32(sx_rbuf *r, bool le, float *out) {
    uint32_t bits = 0; sx_codec_result rc = sx_r_u32(r, le, &bits);
    if (rc != SX_CODEC_OK) return rc;
    memcpy(out, &bits, 4U); return SX_CODEC_OK;
}

SX_CODEC_HELPER sx_codec_result sx_r_f64(sx_rbuf *r, bool le, double *out) {
    uint64_t bits = 0; sx_codec_result rc = sx_r_u64(r, le, &bits);
    if (rc != SX_CODEC_OK) return rc;
    memcpy(out, &bits, 8U); return SX_CODEC_OK;
}

SX_CODEC_HELPER sx_codec_result sx_r_len_field(sx_rbuf *r, size_t width, bool le, size_t *out) {
    if (width == 0U) { *out = r->len - r->pos; return SX_CODEC_OK; }
    if (width == 1U) { uint8_t v = 0; sx_codec_result rc = sx_r_u8(r, &v); if (rc == SX_CODEC_OK) *out = v; return rc; }
    if (width == 2U) { uint16_t v = 0; sx_codec_result rc = sx_r_u16(r, le, &v); if (rc == SX_CODEC_OK) *out = v; return rc; }
    if (width == 4U) {
        uint32_t v = 0; sx_codec_result rc = sx_r_u32(r, le, &v);
        if (rc != SX_CODEC_OK) return rc;
#if SIZE_MAX < UINT32_MAX
        if (v > SIZE_MAX) return SX_CODEC_LENGTH_OVERFLOW;
#endif
        *out = (size_t)v;
        return SX_CODEC_OK;
    }
    return SX_CODEC_INVALID_ARGUMENT;
}

SX_CODEC_HELPER size_t sx_tlv_width(uint8_t wire_type, size_t configured) {
    return wire_type == 4U ? configured : (size_t)1U << (wire_type - 5U);
}
SX_CODEC_HELPER sx_codec_result sx_r_skip_tlv(sx_rbuf *r, uint8_t wire_type, size_t configured) {
    size_t skip = 0;
    sx_codec_result rc = SX_CODEC_OK;
    switch (wire_type) {
    case 0U: skip = 1U; break;
    case 1U: skip = 2U; break;
    case 2U: skip = 4U; break;
    case 3U: skip = 8U; break;
    case 4U: case 5U: case 6U: case 7U: rc = sx_r_len_field(r, sx_tlv_width(wire_type, configured), false, &skip); break;
    default: return SX_CODEC_INVALID_TLV_TAG;
    }
    if (rc != SX_CODEC_OK) return rc;
    const uint8_t *unused = NULL;
    return sx_r_bytes(r, skip, &unused);
}

SX_CODEC_HELPER sx_codec_result sx_r_str_body(sx_rbuf *r, size_t byte_len, sx_str_enc enc, bool null_term, bool bom, bool fixed, char **out_str) {
    const uint8_t *raw = NULL;
    sx_codec_result rc = sx_r_bytes(r, byte_len, &raw);
    if (rc != SX_CODEC_OK) return rc;
    size_t rem = byte_len;
    if (bom) {
        if (enc == SX_ENC_UTF8) {
            if (rem < 3U || raw[0] != 0xEFU || raw[1] != 0xBBU || raw[2] != 0xBFU) return SX_CODEC_INVALID_BOM;
            raw += 3U; rem -= 3U;
        } else if (enc == SX_ENC_UTF16BE) {
            if (rem < 2U || raw[0] != 0xFEU || raw[1] != 0xFFU) return SX_CODEC_INVALID_BOM;
            raw += 2U; rem -= 2U;
        } else {
            if (rem < 2U || raw[0] != 0xFFU || raw[1] != 0xFEU) return SX_CODEC_INVALID_BOM;
            raw += 2U; rem -= 2U;
        }
    }
    if (enc == SX_ENC_UTF8) {
        size_t content_len = rem;
        if (null_term) {
            size_t nul = 0;
            while (nul < rem && raw[nul] != 0U) ++nul;
            if (nul == rem) return SX_CODEC_MISSING_NULL;
            if (!fixed && nul + 1U != rem) return SX_CODEC_TRAILING_BYTES;
            content_len = nul;
        } else if (fixed) {
            while (content_len > 0U && raw[content_len - 1U] == 0U) --content_len;
        }
        size_t i = 0;
        while (i < content_len) { uint32_t cp = 0; rc = sx_utf8_next(raw, content_len, &i, &cp); if (rc != SX_CODEC_OK) return rc; if (cp == 0U) return SX_CODEC_INVALID_UTF8; }
        char *buf = (char *)malloc(content_len + 1U);
        if (buf == NULL) return SX_CODEC_OUT_OF_MEMORY;
        if (content_len > 0U) memcpy(buf, raw, content_len);
        buf[content_len] = '\0';
        *out_str = buf;
        return SX_CODEC_OK;
    }
    /* PRS_SOMEIP_00086: only complete units belong to the decoded string. */
    bool le = (enc == SX_ENC_UTF16LE);
    size_t units = rem / 2U;
    size_t content_units = units;
    if (null_term) {
        size_t nul = 0;
        while (nul < units && sx_get_u16(raw + nul * 2U, le) != 0U) ++nul;
        if (nul == units) return SX_CODEC_MISSING_NULL;
        if (!fixed && nul + 1U != units) return SX_CODEC_TRAILING_BYTES;
        content_units = nul;
    } else if (fixed) {
        while (content_units > 0U && sx_get_u16(raw + (content_units - 1U) * 2U, le) == 0U) --content_units;
    }
    /* Upper bound: each UTF-16 unit expands to at most 3 UTF-8 bytes (or 2 units -> 4 bytes). */
    if (content_units > (SIZE_MAX - 1U) / 3U) return SX_CODEC_LENGTH_OVERFLOW;
    size_t max_utf8 = content_units * 3U + 1U;
    char *buf = (char *)malloc(max_utf8);
    if (buf == NULL) return SX_CODEC_OUT_OF_MEMORY;
    size_t out_pos = 0;
    for (size_t i = 0; i < content_units; ++i) {
        uint16_t u1 = sx_get_u16(raw + i * 2U, le);
        if (u1 == 0U) { free(buf); return SX_CODEC_INVALID_UTF16; }
        uint32_t cp = 0;
        if (u1 >= 0xD800U && u1 <= 0xDBFFU) {
            if (i + 1U >= content_units) { free(buf); return SX_CODEC_INVALID_UTF16; }
            uint16_t u2 = sx_get_u16(raw + (i + 1U) * 2U, le);
            if (u2 < 0xDC00U || u2 > 0xDFFFU) { free(buf); return SX_CODEC_INVALID_UTF16; }
            cp = 0x10000U + (((uint32_t)(u1 - 0xD800U) << 10) | (uint32_t)(u2 - 0xDC00U));
            ++i;
        } else if (u1 >= 0xDC00U && u1 <= 0xDFFFU) {
            free(buf); return SX_CODEC_INVALID_UTF16;
        } else {
            cp = u1;
        }
        if (cp < 0x80U) {
            buf[out_pos++] = (char)cp;
        } else if (cp < 0x800U) {
            buf[out_pos++] = (char)(0xC0U | (cp >> 6));
            buf[out_pos++] = (char)(0x80U | (cp & 0x3FU));
        } else if (cp < 0x10000U) {
            buf[out_pos++] = (char)(0xE0U | (cp >> 12));
            buf[out_pos++] = (char)(0x80U | ((cp >> 6) & 0x3FU));
            buf[out_pos++] = (char)(0x80U | (cp & 0x3FU));
        } else {
            buf[out_pos++] = (char)(0xF0U | (cp >> 18));
            buf[out_pos++] = (char)(0x80U | ((cp >> 12) & 0x3FU));
            buf[out_pos++] = (char)(0x80U | ((cp >> 6) & 0x3FU));
            buf[out_pos++] = (char)(0x80U | (cp & 0x3FU));
        }
    }
    buf[out_pos] = '\0';
    *out_str = buf;
    return SX_CODEC_OK;
}

SX_CODEC_HELPER sx_codec_result sx_r_fixed_str(sx_rbuf *r, size_t fixed_len, sx_str_enc enc, bool null_term, bool bom, char **out_str) {
    if (fixed_len > r->len - r->pos) {
        if (!null_term) return SX_CODEC_TRUNCATED;
        fixed_len = r->len - r->pos;
    }
    return sx_r_str_body(r, fixed_len, enc, null_term, bom, true, out_str);
}

SX_CODEC_HELPER sx_codec_result sx_r_dyn_str(sx_rbuf *r, size_t lw, bool len_le, sx_str_enc enc, bool null_term, bool bom, char **out_str) {
    size_t blen = 0;
    sx_codec_result rc = sx_r_len_field(r, lw, len_le, &blen);
    if (rc != SX_CODEC_OK) return rc;
    return sx_r_str_body(r, blen, enc, null_term, bom, false, out_str);
}

