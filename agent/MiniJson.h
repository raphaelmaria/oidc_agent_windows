#pragma once
// Minimal JSON reader for the Keycloak Admin API responses (UTF-8 in, UTF-8 strings out).
// Enough for objects, arrays, strings, numbers, booleans and null. No external dependency.
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace MiniJson
{
    struct Value
    {
        enum class Type { Null, Bool, Number, String, Array, Object };
        Type type = Type::Null;
        bool boolean = false;
        double number = 0;
        std::string string;
        std::vector<Value> array;
        std::map<std::string, Value> object;

        bool IsObject() const { return type == Type::Object; }
        bool IsArray() const { return type == Type::Array; }

        const Value* Get(const std::string& key) const
        {
            if (type != Type::Object) return nullptr;
            auto it = object.find(key);
            return it == object.end() ? nullptr : &it->second;
        }
        std::string GetString(const std::string& key, const std::string& fallback = std::string()) const
        {
            const Value* v = Get(key);
            return (v && v->type == Type::String) ? v->string : fallback;
        }
        bool GetBool(const std::string& key, bool fallback) const
        {
            const Value* v = Get(key);
            return (v && v->type == Type::Bool) ? v->boolean : fallback;
        }
    };

    class Parser
    {
    public:
        explicit Parser(const std::string& text) : s_(text), i_(0) {}

        bool Parse(Value& out)
        {
            depth_ = 0;
            out = Value();
            SkipWs();
            if (!ParseValue(out)) return false;
            SkipWs();
            return i_ == s_.size();
        }

    private:
        const std::string& s_;
        size_t i_;
        int depth_ = 0;

        void SkipWs()
        {
            while (i_ < s_.size() && (s_[i_] == ' ' || s_[i_] == '\t' || s_[i_] == '\r' || s_[i_] == '\n')) ++i_;
        }

        bool Literal(const char* lit)
        {
            size_t n = strlen(lit);
            if (s_.compare(i_, n, lit) != 0) return false;
            i_ += n;
            return true;
        }

        bool ParseValue(Value& v)
        {
            if (i_ >= s_.size() || ++depth_ > 64) return false;
            bool ok = false;
            char c = s_[i_];
            if (c == '{') ok = ParseObject(v);
            else if (c == '[') ok = ParseArray(v);
            else if (c == '"') { v.type = Value::Type::String; ok = ParseString(v.string); }
            else if (c == 't') { v.type = Value::Type::Bool; v.boolean = true; ok = Literal("true"); }
            else if (c == 'f') { v.type = Value::Type::Bool; v.boolean = false; ok = Literal("false"); }
            else if (c == 'n') { v.type = Value::Type::Null; ok = Literal("null"); }
            else ok = ParseNumber(v);
            --depth_;
            return ok;
        }

        bool ParseNumber(Value& v)
        {
            size_t start = i_;
            while (i_ < s_.size() && (isdigit((unsigned char)s_[i_]) || (s_[i_] && strchr("+-.eE", s_[i_])))) ++i_;
            if (start == i_) return false;
            v.type = Value::Type::Number;
            v.number = atof(s_.substr(start, i_ - start).c_str());
            return true;
        }

        static void AppendUtf8(std::string& out, unsigned cp)
        {
            if (cp < 0x80) out += (char)cp;
            else if (cp < 0x800) { out += (char)(0xC0 | (cp >> 6)); out += (char)(0x80 | (cp & 0x3F)); }
            else if (cp < 0x10000) { out += (char)(0xE0 | (cp >> 12)); out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F)); }
            else { out += (char)(0xF0 | (cp >> 18)); out += (char)(0x80 | ((cp >> 12) & 0x3F)); out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F)); }
        }

        bool Hex4(unsigned& cp)
        {
            if (i_ + 4 > s_.size()) return false;
            cp = 0;
            for (int k = 0; k < 4; ++k)
            {
                char h = s_[i_++];
                cp <<= 4;
                if (h >= '0' && h <= '9') cp |= h - '0';
                else if (h >= 'a' && h <= 'f') cp |= h - 'a' + 10;
                else if (h >= 'A' && h <= 'F') cp |= h - 'A' + 10;
                else return false;
            }
            return true;
        }

        bool ParseString(std::string& out)
        {
            ++i_; // opening quote
            out.clear();
            while (i_ < s_.size())
            {
                char c = s_[i_++];
                if (c == '"') return true;
                if (c != '\\') { out += c; continue; }
                if (i_ >= s_.size()) return false;
                char e = s_[i_++];
                switch (e)
                {
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                case 'u':
                {
                    unsigned cp;
                    if (!Hex4(cp)) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF && i_ + 6 <= s_.size() && s_[i_] == '\\' && s_[i_ + 1] == 'u')
                    {
                        i_ += 2;
                        unsigned lo;
                        if (!Hex4(lo)) return false;
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    }
                    AppendUtf8(out, cp);
                    break;
                }
                default: return false;
                }
            }
            return false;
        }

        bool ParseArray(Value& v)
        {
            v.type = Value::Type::Array;
            ++i_;
            SkipWs();
            if (i_ < s_.size() && s_[i_] == ']') { ++i_; return true; }
            while (i_ < s_.size())
            {
                SkipWs();
                Value item;
                if (!ParseValue(item)) return false;
                v.array.push_back(std::move(item));
                SkipWs();
                if (i_ < s_.size() && s_[i_] == ',') { ++i_; continue; }
                if (i_ < s_.size() && s_[i_] == ']') { ++i_; return true; }
                return false;
            }
            return false;
        }

        bool ParseObject(Value& v)
        {
            v.type = Value::Type::Object;
            ++i_;
            SkipWs();
            if (i_ < s_.size() && s_[i_] == '}') { ++i_; return true; }
            while (i_ < s_.size())
            {
                SkipWs();
                if (i_ >= s_.size() || s_[i_] != '"') return false;
                std::string key;
                if (!ParseString(key)) return false;
                SkipWs();
                if (i_ >= s_.size() || s_[i_] != ':') return false;
                ++i_;
                SkipWs();
                Value item;
                if (!ParseValue(item)) return false;
                v.object[key] = std::move(item);
                SkipWs();
                if (i_ < s_.size() && s_[i_] == ',') { ++i_; continue; }
                if (i_ < s_.size() && s_[i_] == '}') { ++i_; return true; }
                return false;
            }
            return false;
        }
    };

    inline bool Parse(const std::string& text, Value& out)
    {
        Parser p(text);
        return p.Parse(out);
    }
}
