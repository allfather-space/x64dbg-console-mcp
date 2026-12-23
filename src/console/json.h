#pragma once

// Minimal JSON value + writer + human-readable renderer used by x64dbg-console.
// Only what the console needs: building values and serializing them.

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>
#include <utility>
#include <vector>

class JValue
{
public:
    enum class Type { Null, Bool, Int, UInt, Double, String, Array, Object };

    JValue() : mType(Type::Null) {}
    JValue(std::nullptr_t) : mType(Type::Null) {}
    JValue(bool b) : mType(Type::Bool), mBool(b) {}
    JValue(int v) : mType(Type::Int), mInt(v) {}
    JValue(long v) : mType(Type::Int), mInt(v) {}
    JValue(long long v) : mType(Type::Int), mInt(v) {}
    JValue(unsigned int v) : mType(Type::UInt), mUInt(v) {}
    JValue(unsigned long v) : mType(Type::UInt), mUInt(v) {}
    JValue(unsigned long long v) : mType(Type::UInt), mUInt(v) {}
    JValue(double v) : mType(Type::Double), mDouble(v) {}
    JValue(const char* s) : mType(s ? Type::String : Type::Null), mString(s ? s : "") {}
    JValue(std::string s) : mType(Type::String), mString(std::move(s)) {}

    static JValue array()
    {
        JValue v;
        v.mType = Type::Array;
        return v;
    }

    static JValue object()
    {
        JValue v;
        v.mType = Type::Object;
        return v;
    }

    Type type() const { return mType; }
    bool isScalar() const { return mType != Type::Array && mType != Type::Object; }
    bool isObject() const { return mType == Type::Object; }
    bool isArray() const { return mType == Type::Array; }

    // Array
    JValue & push(JValue v)
    {
        mType = Type::Array;
        mItems.push_back(std::move(v));
        return mItems.back();
    }
    const std::vector<JValue> & items() const { return mItems; }
    size_t size() const { return mType == Type::Object ? mMembers.size() : mItems.size(); }

    // Object (insertion ordered)
    JValue & set(const std::string & key, JValue v)
    {
        mType = Type::Object;
        for(auto & m : mMembers)
        {
            if(m.first == key)
            {
                m.second = std::move(v);
                return m.second;
            }
        }
        mMembers.emplace_back(key, std::move(v));
        return mMembers.back().second;
    }
    const std::vector<std::pair<std::string, JValue>> & members() const { return mMembers; }
    const JValue* get(const std::string & key) const
    {
        for(auto & m : mMembers)
            if(m.first == key)
                return &m.second;
        return nullptr;
    }

    std::string dump() const
    {
        std::string out;
        write(out);
        return out;
    }

    // Scalar to plain text (no quotes) for human rendering.
    std::string text() const
    {
        switch(mType)
        {
        case Type::Null:
            return "null";
        case Type::Bool:
            return mBool ? "true" : "false";
        case Type::Int:
            return std::to_string(mInt);
        case Type::UInt:
            return std::to_string(mUInt);
        case Type::Double:
            return std::to_string(mDouble);
        case Type::String:
            return mString;
        default:
            return dump();
        }
    }

    static void escape(std::string & out, const std::string & s)
    {
        out.push_back('"');
        const unsigned char* p = (const unsigned char*)s.data();
        const unsigned char* end = p + s.size();
        while(p < end)
        {
            unsigned char c = *p;
            switch(c)
            {
            case '"':
                out += "\\\"";
                p++;
                continue;
            case '\\':
                out += "\\\\";
                p++;
                continue;
            case '\n':
                out += "\\n";
                p++;
                continue;
            case '\r':
                out += "\\r";
                p++;
                continue;
            case '\t':
                out += "\\t";
                p++;
                continue;
            default:
                break;
            }
            if(c < 0x20 || c == 0x7F)
            {
                char buf[8];
                sprintf_s(buf, "\\u%04x", c);
                out += buf;
                p++;
                continue;
            }
            if(c < 0x80)
            {
                out.push_back((char)c);
                p++;
                continue;
            }
            // Validate UTF-8 sequence, replace invalid bytes with U+FFFD
            int len = (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 0;
            bool ok = len != 0 && p + len <= end;
            for(int i = 1; ok && i < len; i++)
                ok = (p[i] & 0xC0) == 0x80;
            if(ok)
            {
                out.append((const char*)p, len);
                p += len;
            }
            else
            {
                out += "\\ufffd";
                p++;
            }
        }
        out.push_back('"');
    }

private:
    void write(std::string & out) const
    {
        switch(mType)
        {
        case Type::Null:
            out += "null";
            break;
        case Type::Bool:
            out += mBool ? "true" : "false";
            break;
        case Type::Int:
            out += std::to_string(mInt);
            break;
        case Type::UInt:
            out += std::to_string(mUInt);
            break;
        case Type::Double:
        {
            char buf[64];
            sprintf_s(buf, "%.17g", mDouble);
            out += buf;
        }
        break;
        case Type::String:
            escape(out, mString);
            break;
        case Type::Array:
        {
            out.push_back('[');
            bool first = true;
            for(auto & item : mItems)
            {
                if(!first)
                    out.push_back(',');
                first = false;
                item.write(out);
            }
            out.push_back(']');
        }
        break;
        case Type::Object:
        {
            out.push_back('{');
            bool first = true;
            for(auto & m : mMembers)
            {
                if(!first)
                    out.push_back(',');
                first = false;
                escape(out, m.first);
                out.push_back(':');
                m.second.write(out);
            }
            out.push_back('}');
        }
        break;
        }
    }

    Type mType;
    bool mBool = false;
    long long mInt = 0;
    unsigned long long mUInt = 0;
    double mDouble = 0;
    std::string mString;
    std::vector<JValue> mItems;
    std::vector<std::pair<std::string, JValue>> mMembers;
};

// Render a JSON value for humans: objects as "key: value" lines, arrays of
// flat objects as aligned tables, nested data indented.
inline void JRender(const JValue & v, std::string & out, int indent = 0)
{
    auto pad = std::string(indent, ' ');
    if(v.isScalar())
    {
        out += pad + v.text() + "\n";
        return;
    }
    if(v.isObject())
    {
        size_t keyWidth = 0;
        for(auto & m : v.members())
            if(m.second.isScalar())
                keyWidth = (std::max)(keyWidth, m.first.size());
        for(auto & m : v.members())
        {
            if(m.second.isScalar())
            {
                out += pad + m.first + ":" + std::string(keyWidth - m.first.size() + 1, ' ') + m.second.text() + "\n";
            }
            else
            {
                out += pad + m.first + ":";
                if(m.second.size() == 0)
                {
                    out += m.second.isArray() ? " (none)\n" : " {}\n";
                    continue;
                }
                out += "\n";
                JRender(m.second, out, indent + 2);
            }
        }
        return;
    }
    // Array
    auto & items = v.items();
    bool table = !items.empty();
    for(auto & item : items)
    {
        if(!item.isObject())
        {
            table = false;
            break;
        }
        for(auto & m : item.members())
            if(!m.second.isScalar())
                table = false;
    }
    if(!table)
    {
        for(auto & item : items)
        {
            if(item.isScalar())
                out += pad + item.text() + "\n";
            else
            {
                JRender(item, out, indent);
                if(item.isObject())
                    out += "\n";
            }
        }
        return;
    }
    std::vector<std::string> columns;
    for(auto & item : items)
        for(auto & m : item.members())
            if(std::find(columns.begin(), columns.end(), m.first) == columns.end())
                columns.push_back(m.first);
    std::vector<size_t> widths(columns.size());
    for(size_t c = 0; c < columns.size(); c++)
        widths[c] = columns[c].size();
    for(auto & item : items)
        for(size_t c = 0; c < columns.size(); c++)
            if(auto cell = item.get(columns[c]))
                widths[c] = (std::max)(widths[c], (std::min)(cell->text().size(), (size_t)80));
    auto row = [&](const std::vector<std::string> & cells)
    {
        std::string line = pad;
        for(size_t c = 0; c < cells.size(); c++)
        {
            auto cell = cells[c];
            if(cell.size() > 80)
                cell = cell.substr(0, 77) + "...";
            line += cell;
            if(c + 1 < cells.size())
                line += std::string(widths[c] - cell.size() + 2, ' ');
        }
        while(!line.empty() && line.back() == ' ')
            line.pop_back();
        out += line + "\n";
    };
    row(columns);
    std::vector<std::string> sep;
    for(auto w : widths)
        sep.push_back(std::string(w, '-'));
    row(sep);
    for(auto & item : items)
    {
        std::vector<std::string> cells;
        for(auto & col : columns)
        {
            auto cell = item.get(col);
            cells.push_back(cell ? (cell->type() == JValue::Type::Null ? "" : cell->text()) : "");
        }
        row(cells);
    }
}
