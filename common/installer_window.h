#pragma once
#include <windows.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <objidl.h>
#include <shellapi.h>
#include <usp10.h>
#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <exception>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>
// The GDI+ headers use min and max, which NOMINMAX removes.
namespace Gdiplus {
using std::max;
using std::min;
}
#include <gdiplus.h>

// The window that every installer program shows: an icon with a title, some blocks of text, links and buttons.
// installer_texts.h has the texts. All sizes are for 96 DPI.
namespace InstallerWindow {
enum class Icon { Ok, Bad, Info, Shield, Folder, Bin, Down, Again };
enum class Look { Go, Plain, Delete, Link };

struct Choice {
    int id;
    std::wstring label;
    Look look;
    std::wstring opens = {}; // An address. The window stays when this choice is clicked.
};
struct Span {
    std::wstring text;
    bool isFilledIn = false; // Brighter, and in one line if possible.
};
struct Block {
    enum class Kind {
        Text,
        Small,
        Path,
        ShortPath,    // In one line, without the middle folders if it is too long.
        Rows,         // Pairs of spans: a label and a path.
        Columns,      // Rows of four spans: two times a label and a text.
        Progress,     // The bar.
        ProgressText, // What Content::progressText returns.
    };
    Kind kind;
    std::vector<Span> spans = {};
};
struct Content {
    std::wstring caption;
    Icon icon = Icon::Info;
    std::wstring title;
    std::vector<Block> blocks;
    std::vector<Choice> choices; // From left to right. The links are at the left of the buttons.
    int focused = IDOK;          // Enter clicks it as long as the user does not move the focus.
    int cancelled = IDOK;        // The answer for Escape and the close button.
    bool isTopMost = true;
    std::function<std::wstring(uint64_t done, uint64_t total)> progressText = {};
};

inline constexpr const wchar_t* CLASS_NAME = L"EasyInject.DarkDialog";
constexpr int FONT_RESOURCES[] = {201, 202, 203}; // The same numbers as in installer_fonts.rc.in.

namespace Detail {
constexpr UINT WM_APP_FINISHED = WM_APP + 1;
constexpr UINT_PTR PROGRESS_TIMER = 1, ANSWER_TIMER = 2;
constexpr int TEXT_ID = 1001;

constexpr DWORD BACKGROUND = 0x151619, INK = 0xf1f1f3, MUTED = 0xa9aab1, DIM = 0x8f9098, UNDERLINE = 0x4a4b53,
                WINDOW_BORDER = 0x2b2c32, TRACK = 0x2b2c32, BAR = 0xe6e6ea, FOCUS = 0x8ab4f8;
constexpr float WIDTH = 460, SIDE = 20, TOP = 10, GAP = 10, FOOTER_TOP = 16, FOOTER_BOTTOM = 18, ICON = 20, ICON_GAP = 9,
                ROW_GAP = 5, LABEL_GAP = 14, COLUMN_GAP = 12, BUTTON_HEIGHT = 32, BUTTON_MIN_WIDTH = 80, BUTTON_PADDING = 14,
                BUTTON_GAP = 8, LINK_GAP = 16, LINK_HEIGHT = 24, RADIUS = 6, BUTTON_TEXT = 13.5f, BAR_HEIGHT = 6, RING_GAP = 2, RING = 2;

inline Gdiplus::Color color(DWORD rgb) { return Gdiplus::Color(0xff000000 | rgb); }
inline COLORREF colorRef(DWORD rgb) { return RGB(rgb >> 16 & 0xff, rgb >> 8 & 0xff, rgb & 0xff); }

// ---- Text -----------------------------------------------------------------------------------------------------------
// GDI+ does not kern and moves glyphs to whole pixels. So Uniscribe chooses and places the glyphs at a large size, and
// GDI+ only fills their outlines. The line breaks are then the same at every DPI.

enum Weight { REGULAR, MEDIUM, SEMIBOLD, WEIGHTS };
constexpr int DOTS = -1; // Figtree has no vertical ellipsis. It is drawn as three circles.
constexpr wchar_t DOTS_CHARACTER = L'\u22ee';
constexpr float DOTS_WIDTH = 9 / 13.0f;
constexpr float SHAPING_SIZE = 2048;

struct Face {
    HFONT font = nullptr;
    SCRIPT_CACHE cache = nullptr;
    std::map<UINT16, std::unique_ptr<Gdiplus::GraphicsPath>> outlines;
    float middle = 0; // From the baseline to the middle of a line, for a font size of 1.
};
struct Glyphs {
    int face;
    float size;
    DWORD color;
    std::vector<UINT16> ids;
    std::vector<Gdiplus::PointF> positions;
};

class Fonts {
    HDC dc_ = CreateCompatibleDC(nullptr);
    std::deque<Face> faces_;
    bool hasFallbacks_ = false;

    // GDI uses another font if there is none with this name. That is fine unless it has to be the embedded one.
    bool add(const wchar_t* name, bool isEmbedded = false) {
        Face face;
        face.font = CreateFontW(-static_cast<int>(SHAPING_SIZE), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH | FF_DONTCARE, name);
        if (!face.font) return false;
        SelectObject(dc_, face.font);
        wchar_t used[LF_FACESIZE]{};
        GetTextFaceW(dc_, LF_FACESIZE, used);
        OUTLINETEXTMETRICW metrics{sizeof(metrics)};
        if ((isEmbedded && _wcsicmp(used, name) != 0) || !GetOutlineTextMetricsW(dc_, sizeof(metrics), &metrics)) {
            DeleteObject(face.font);
            return false;
        }
        face.middle = (metrics.otmMacAscent + metrics.otmMacDescent) / 2.0f / SHAPING_SIZE;
        faces_.push_back(std::move(face));
        return true;
    }

    // GDI would mix the embedded fonts up with a Figtree that is installed on the PC, which can have other glyph numbers.
    // So the copies in memory get another name of the same length.
    static void rename(std::vector<BYTE>& font) {
        const std::string from("\0F\0i\0g\0t\0r\0e\0e", 14), to("\0T\0s\0c\0F\0i\0g\0t", 14);
        for (auto at = font.begin(); (at = std::search(at, font.end(), from.begin(), from.end())) != font.end();)
            at = std::copy(to.begin(), to.end(), at);
    }

    bool addEmbedded() {
        for (const int id : FONT_RESOURCES) {
            const HRSRC resource = FindResourceW(nullptr, MAKEINTRESOURCEW(id), RT_RCDATA);
            const HGLOBAL loaded = resource ? LoadResource(nullptr, resource) : nullptr;
            const auto* bytes = loaded ? static_cast<const BYTE*>(LockResource(loaded)) : nullptr;
            if (!bytes) return false;
            std::vector<BYTE> font(bytes, bytes + SizeofResource(nullptr, resource));
            rename(font);
            DWORD count = 0;
            if (!AddFontMemResourceEx(font.data(), static_cast<DWORD>(font.size()), nullptr, &count)) return false;
        }
        const bool added = add(L"TscFigt", true) && add(L"TscFigt Medium", true) && add(L"TscFigt SemiBold", true);
        if (!added) faces_.clear();
        return added;
    }

    // Places the text from left to right and returns its width.
    float shape(const std::wstring& text, int index, float size, float spacing, Glyphs* out, float x, float y) {
        Face& face = faces_[index];
        SelectObject(dc_, face.font);
        const float scale = size / SHAPING_SIZE, start = x;
        const int length = static_cast<int>(text.size());
        SCRIPT_CONTROL control{};
        SCRIPT_STATE state{};
        std::vector<SCRIPT_ITEM> items(length + 2);
        std::vector<OPENTYPE_TAG> scripts(length + 2);
        int count = 0;
        if (FAILED(ScriptItemizeOpenType(text.c_str(), length, length + 1, &control, &state, items.data(), scripts.data(), &count)))
            return 0;
        std::vector<BYTE> levels(count);
        std::vector<int> order(count);
        for (int i = 0; i < count; ++i) levels[i] = static_cast<BYTE>(items[i].a.s.uBidiLevel);
        if (FAILED(ScriptLayout(count, levels.data(), order.data(), nullptr))) return 0;
        for (const int i : order) {
            const wchar_t* characters = text.c_str() + items[i].iCharPos;
            const int characterCount = items[i + 1].iCharPos - items[i].iCharPos;
            const int limit = characterCount * 3 / 2 + 16;
            SCRIPT_ANALYSIS analysis = items[i].a;
            std::vector<WORD> clusters(characterCount), ids(limit);
            std::vector<SCRIPT_CHARPROP> characterProperties(characterCount);
            std::vector<SCRIPT_GLYPHPROP> properties(limit);
            int glyphCount = 0;
            const auto shapeItem = [&] {
                return ScriptShapeOpenType(dc_, &face.cache, &analysis, scripts[i], 0, nullptr, nullptr, 0, characters,
                                           characterCount, limit, clusters.data(), characterProperties.data(), ids.data(),
                                           properties.data(), &glyphCount);
            };
            if (FAILED(shapeItem())) {
                analysis.eScript = SCRIPT_UNDEFINED; // The font does not know this script.
                if (FAILED(shapeItem())) continue;
            }
            std::vector<int> advances(glyphCount);
            std::vector<GOFFSET> offsets(glyphCount);
            if (FAILED(ScriptPlaceOpenType(dc_, &face.cache, &analysis, scripts[i], 0, nullptr, nullptr, 0, characters,
                                           clusters.data(), characterProperties.data(), characterCount, ids.data(),
                                           properties.data(), glyphCount, advances.data(), offsets.data(), nullptr)))
                continue;
            for (int glyph = 0; glyph < glyphCount; ++glyph) {
                if (out) {
                    out->ids.push_back(ids[glyph]);
                    out->positions.push_back({x + offsets[glyph].du * scale, y - offsets[glyph].dv * scale});
                }
                x += advances[glyph] * scale + spacing;
            }
        }
        return x - start;
    }

    // Glyph 0 is the box for a missing character.
    bool covers(int face, const std::wstring& cluster) {
        Glyphs glyphs{};
        shape(cluster, face, 1, 0, &glyphs, 0, 0);
        return !glyphs.ids.empty() && std::find(glyphs.ids.begin(), glyphs.ids.end(), UINT16(0)) == glyphs.ids.end();
    }

public:
    Fonts() {
        if (addEmbedded()) return;
        for (const auto* name : {L"Segoe UI", L"Segoe UI Semibold", L"Segoe UI Semibold"})
            if (!add(name)) return;
    }

    // Never freed, so that the fonts outlive every window. Null if GDI+ or all fonts are missing.
    static Fonts* get() {
        static Fonts* const fonts = []() -> Fonts* {
            ULONG_PTR token = 0;
            const Gdiplus::GdiplusStartupInput input;
            if (Gdiplus::GdiplusStartup(&token, &input, nullptr) != Gdiplus::Ok) return nullptr;
            auto* created = new Fonts();
            return created->faces_.size() >= WEIGHTS ? created : nullptr;
        }();
        return fonts;
    }

    const Face& face(int index) const { return faces_[index]; }

    // The shape of a glyph at the size of the font, with the baseline at 0.
    const Gdiplus::GraphicsPath& outline(int index, UINT16 glyph) {
        auto& path = faces_[index].outlines[glyph];
        if (path) return *path;
        path = std::make_unique<Gdiplus::GraphicsPath>(Gdiplus::FillModeWinding);
        SelectObject(dc_, faces_[index].font);
        const MAT2 identity{{0, 1}, {0, 0}, {0, 0}, {0, 1}};
        GLYPHMETRICS metrics{};
        const UINT format = GGO_BEZIER | GGO_GLYPH_INDEX | GGO_UNHINTED;
        const DWORD size = GetGlyphOutlineW(dc_, glyph, format, &metrics, 0, nullptr, &identity);
        if (size == 0 || size == GDI_ERROR) return *path; // A space.
        std::vector<BYTE> data(size);
        if (GetGlyphOutlineW(dc_, glyph, format, &metrics, size, data.data(), &identity) == GDI_ERROR) return *path;
        const auto value = [](FIXED f) { return f.value + f.fract / 65536.0f; };
        const auto point = [&](const POINTFX& p) { return Gdiplus::PointF(value(p.x), -value(p.y)); };
        for (const BYTE* contour = data.data(); contour < data.data() + size;) {
            const auto& header = *reinterpret_cast<const TTPOLYGONHEADER*>(contour);
            Gdiplus::PointF at = point(header.pfxStart);
            path->StartFigure();
            for (const BYTE* part = contour + sizeof(header); part < contour + header.cb;) {
                const auto& curve = *reinterpret_cast<const TTPOLYCURVE*>(part);
                std::vector<Gdiplus::PointF> points{at};
                for (WORD i = 0; i < curve.cpfx; ++i) points.push_back(point(curve.apfx[i]));
                if (curve.wType == TT_PRIM_LINE) path->AddLines(points.data(), static_cast<INT>(points.size()));
                else path->AddBeziers(points.data(), static_cast<INT>(points.size()));
                at = points.back();
                part += sizeof(TTPOLYCURVE) + (curve.cpfx - 1) * sizeof(POINTFX);
            }
            path->CloseFigure();
            contour += header.cb;
        }
        return *path;
    }

    // The first font that has the character. Names of instances can have any.
    int faceFor(const std::wstring& cluster, Weight weight) {
        if (cluster[0] == DOTS_CHARACTER) return DOTS;
        if ((cluster[0] < 0x7f && cluster.size() == 1) || covers(weight, cluster)) return weight;
        if (!hasFallbacks_) {
            hasFallbacks_ = true;
            for (const auto* name : {L"Segoe UI", L"Microsoft YaHei UI", L"Yu Gothic UI", L"Malgun Gothic", L"Microsoft JhengHei UI",
                                     L"Leelawadee UI", L"Nirmala UI", L"Segoe UI Emoji", L"Segoe UI Symbol", L"SimSun-ExtB",
                                     L"Ebrima", L"Segoe UI Historic"})
                add(name);
        }
        for (int i = WEIGHTS; i < static_cast<int>(faces_.size()); ++i)
            if (covers(i, cluster)) return i;
        return weight;
    }

    float width(const std::wstring& text, int face, float size, float spacing = 0) {
        return face == DOTS ? size * DOTS_WIDTH * text.size() : shape(text, face, size, spacing, nullptr, 0, 0);
    }
    float place(const std::wstring& text, float x, float y, float spacing, Glyphs& out) {
        if (out.face != DOTS) return shape(text, out.face, out.size, spacing, &out, x, y);
        for (size_t i = 0; i < text.size(); ++i) out.positions.push_back({x + i * out.size * DOTS_WIDTH, y});
        return width(text, DOTS, out.size);
    }
};

// ---- Drawing --------------------------------------------------------------------------------------------------------

// Lines and curves of an SVG path, without arcs.
inline void addSvgPath(Gdiplus::GraphicsPath& path, const char* data) {
    using Gdiplus::PointF;
    PointF at, start;
    char command = 0;
    const auto number = [&] {
        char* end = nullptr;
        const float value = std::strtof(data, &end);
        data = end;
        return value;
    };
    for (;;) {
        while (*data == ' ') ++data;
        if (!*data) return;
        if (isalpha(static_cast<unsigned char>(*data))) command = *data++;
        const bool isRelative = islower(static_cast<unsigned char>(command)) != 0;
        const PointF origin = isRelative ? at : PointF();
        const auto point = [&] {
            const float x = number();
            return PointF(origin.X + x, origin.Y + number());
        };
        PointF to = at;
        switch (tolower(command)) {
        case 'm':
            at = start = point();
            path.StartFigure();
            command = isRelative ? 'l' : 'L';
            continue;
        case 'z':
            path.CloseFigure();
            at = start;
            continue;
        case 'c': {
            const PointF first = point(), second = point();
            to = point();
            path.AddBezier(at, first, second, to);
            at = to;
            continue;
        }
        case 'h': to.X = origin.X + number(); break;
        case 'v': to.Y = origin.Y + number(); break;
        default: to = point();
        }
        path.AddLine(at, to);
        at = to;
    }
}

struct IconShape {
    DWORD color;
    bool hasRing;
    const char* path;
};
inline IconShape iconShape(Icon icon) {
    switch (icon) {
    case Icon::Ok: return {0x4cc38a, true, "M6.4 10.3l2.5 2.5 4.7-5.2"};
    case Icon::Bad: return {0xf0626c, true, "M7.3 7.3l5.4 5.4M12.7 7.3l-5.4 5.4"};
    case Icon::Shield:
        return {0xe0a63a, false, "M10 1.9l6.6 2.4v5c0 4.1-2.7 7.2-6.6 8.8-3.9-1.6-6.6-4.7-6.6-8.8v-5zM10 6.4v4M10 13.2v.1"};
    case Icon::Folder:
        return {0xe0a63a, false,
                "M2 5.2c0-.8.6-1.4 1.4-1.4h3.9l2 2.3h7.3c.8 0 1.4.6 1.4 1.4v7.3c0 .8-.6 1.4-1.4 1.4H3.4c-.8 0-1.4-.6-1.4-1.4z"};
    case Icon::Bin:
        return {0xf0626c, false, "M3.4 5.3h13.2M7.6 5.1V3.2h4.8v1.9M5 5.5l.8 11.3h8.4L15 5.5M8.4 8.8v4.8M11.6 8.8v4.8"};
    case Icon::Down: return {0x6ea2ec, true, "M10 6v7.4M6.9 10.5l3.1 3.1 3.1-3.1"};
    case Icon::Again: // The arc of the arrow as curves.
        return {0x6ea2ec, false,
                "M16.2 6.6C14.35 3.48 10.46 2.22 7.13 3.67 3.8 5.12 2.07 8.82 3.1 12.3 4.12 15.78 7.58 17.96 11.16 17.38 14.75 "
                "16.79 17.34 13.63 17.2 10M16.6 2.9v4h-4"};
    default: return {0xe0a63a, true, "M10 5.8v5M10 13.9v.1"};
    }
}

inline void drawIcon(Gdiplus::Graphics& graphics, Icon icon, float x, float y, float scale) {
    const auto shape = iconShape(icon);
    Gdiplus::GraphicsPath path;
    if (shape.hasRing) path.AddEllipse(1.8f, 1.8f, 16.4f, 16.4f);
    addSvgPath(path, shape.path);
    Gdiplus::Pen pen(color(shape.color), 1.6f);
    pen.SetLineCap(Gdiplus::LineCapRound, Gdiplus::LineCapRound, Gdiplus::DashCapRound);
    pen.SetLineJoin(Gdiplus::LineJoinRound);
    const auto saved = graphics.Save();
    graphics.TranslateTransform(x, y);
    graphics.ScaleTransform(scale, scale);
    graphics.DrawPath(&pen, &path);
    graphics.Restore(saved);
}

inline void addRoundRect(Gdiplus::GraphicsPath& path, const Gdiplus::RectF& rect, float radius) {
    const float d = radius * 2, right = rect.GetRight() - d, bottom = rect.GetBottom() - d;
    path.AddArc(rect.X, rect.Y, d, d, 180, 90);
    path.AddArc(right, rect.Y, d, d, 270, 90);
    path.AddArc(right, bottom, d, d, 0, 90);
    path.AddArc(rect.X, bottom, d, d, 90, 90);
    path.CloseFigure();
}
inline void fillRoundRect(Gdiplus::Graphics& graphics, const Gdiplus::RectF& rect, float radius, DWORD rgb) {
    Gdiplus::GraphicsPath path;
    addRoundRect(path, rect, radius);
    const Gdiplus::SolidBrush brush(color(rgb));
    graphics.FillPath(&brush, &path);
}

inline void drawGlyphs(Gdiplus::Graphics& graphics, const Glyphs& glyphs) {
    const Gdiplus::SolidBrush brush(color(glyphs.color));
    if (glyphs.face == DOTS) {
        const float unit = glyphs.size / 13, radius = 1.25f * unit;
        for (const auto& at : glyphs.positions)
            for (const float y : {-9.0f, -4.5f, 0.0f})
                graphics.FillEllipse(&brush, at.X + 4 * unit - radius, at.Y + y * unit - radius, 2 * radius, 2 * radius);
        return;
    }
    const float scale = glyphs.size / SHAPING_SIZE;
    Gdiplus::GraphicsPath text(Gdiplus::FillModeWinding);
    for (size_t i = 0; i < glyphs.ids.size(); ++i) {
        const auto& outline = Fonts::get()->outline(glyphs.face, glyphs.ids[i]);
        if (outline.GetPointCount() == 0) continue;
        const std::unique_ptr<Gdiplus::GraphicsPath> glyph(outline.Clone());
        const Gdiplus::Matrix place(scale, 0, 0, scale, glyphs.positions[i].X, glyphs.positions[i].Y);
        glyph->Transform(&place);
        text.AddPath(glyph.get(), FALSE);
    }
    graphics.FillPath(&brush, &text);
    if (glyphs.color == BACKGROUND) return;
    // Light text on a dark background looks too thin without this, as in browsers.
    const Gdiplus::Pen edge(Gdiplus::Color(0x50000000 | glyphs.color), 1);
    graphics.DrawPath(&edge, &text);
}

// Draws into a bitmap first, so that nothing flickers.
template <class Draw> void paintBuffered(HDC target, const RECT& rect, Draw draw) {
    const int width = rect.right - rect.left, height = rect.bottom - rect.top;
    const HDC dc = CreateCompatibleDC(target);
    const HBITMAP bitmap = CreateCompatibleBitmap(target, width, height);
    const HGDIOBJ old = SelectObject(dc, bitmap);
    {
        Gdiplus::Graphics graphics(dc);
        graphics.Clear(color(BACKGROUND));
        graphics.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        graphics.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHalf);
        draw(graphics);
    }
    BitBlt(target, rect.left, rect.top, width, height, dc, 0, 0, SRCCOPY);
    SelectObject(dc, old);
    DeleteObject(bitmap);
    DeleteDC(dc);
}

// ---- Layout ---------------------------------------------------------------------------------------------------------

// Characters that belong to the one before them, such as accents and the second half of a surrogate pair.
inline bool continuesCluster(const std::wstring& text, size_t i) {
    WORD type = 0;
    const wchar_t c = text[i];
    if (i == 0) return false;
    if (IS_LOW_SURROGATE(c) || c == 0x200d || text[i - 1] == 0x200d || (c >= 0xfe00 && c <= 0xfe0f)) return true;
    return GetStringTypeW(CT_CTYPE3, &c, 1, &type) && (type & C3_NONSPACING);
}

struct Picture {
    std::vector<Glyphs> glyphs;
    std::vector<Gdiplus::RectF> choices;
    Gdiplus::RectF bar;
    float iconTop = 0;
    float textBottom = 0;
    float height = 0;
};

// A path in one line: C:\Users\...\instances\Name. The drive and the last two parts always stay.
inline std::wstring shortenPath(const std::filesystem::path& path, const std::function<bool(const std::wstring&)>& fits) {
    if (fits(path.wstring())) return path.wstring();
    std::vector<std::wstring> parts;
    for (const auto& part : path.relative_path()) parts.push_back(part.wstring());
    std::wstring root = path.root_path().wstring();
    if (root.compare(0, 2, L"\\\\") == 0 && !parts.empty()) { // The share belongs to the server name.
        root += parts.front() + L"\\";
        parts.erase(parts.begin());
    }
    if (parts.size() < 3) return path.wstring();
    std::wstring result;
    for (size_t kept = parts.size() - 2; kept-- > 0;) {
        result = root;
        for (size_t i = 0; i < kept; ++i) result += parts[i] + L"\\";
        result += L"\u2026\\" + parts[parts.size() - 2] + L"\\" + parts.back();
        if (fits(result)) break;
    }
    return result;
}

enum class Breaks { Words, Folders };
struct Style {
    Weight weight;
    float size, lineHeight;
    DWORD color;
    Breaks breaks = Breaks::Words;
    float spacing = 0;
};
constexpr Style TITLE{SEMIBOLD, 18, 1.3f, INK, Breaks::Words, -0.18f}, TEXT_STYLE{REGULAR, 14, 1.45f, MUTED},
    SMALL{REGULAR, 13, 1.45f, MUTED}, PATH{REGULAR, 13, 1.45f, DIM, Breaks::Folders},
    VALUE{REGULAR, 13, 1.45f, INK, Breaks::Folders};

class Layout {
    Picture picture_;
    const float scale_;

    struct Piece {
        std::wstring text;
        int face;
        DWORD color;
    };

    // One paragraph with the font and colour of every character.
    struct Paragraph {
        std::wstring text;
        std::vector<int> faces;
        std::vector<bool> filledIn;

        Paragraph(const std::vector<Span>& spans, Weight weight) {
            for (const auto& span : spans) {
                for (const wchar_t c : span.text) {
                    if (c == L'\r') continue;
                    text += c == L'\t' ? L' ' : c;
                    filledIn.push_back(span.isFilledIn);
                }
            }
            for (size_t i = 0; i < text.size();) {
                size_t end = i + 1;
                while (end < text.size() && continuesCluster(text, end)) ++end;
                faces.insert(faces.end(), end - i, text[i] == L'\n' ? weight : Fonts::get()->faceFor(text.substr(i, end - i), weight));
                i = end;
            }
        }
        std::vector<Piece> pieces(size_t from, size_t to, DWORD plain) const {
            std::vector<Piece> result;
            for (size_t i = from; i < to; ++i) {
                const DWORD rgb = filledIn[i] ? INK : plain;
                if (result.empty() || result.back().face != faces[i] || result.back().color != rgb)
                    result.push_back({{}, faces[i], rgb});
                result.back().text += text[i];
            }
            return result;
        }
        // Preferred places first, then any space or folder, then any character.
        bool canBreak(size_t i, Breaks breaks, int attempt) const {
            const wchar_t before = text[i - 1];
            const bool isWord = before == L' ' && text[i] != L' ', isFolder = before == L'\\' || before == L'/';
            if (attempt == 0) return breaks == Breaks::Folders ? isFolder : isWord && !filledIn[i - 1];
            if (attempt == 1) return isWord || isFolder;
            return !continuesCluster(text, i);
        }
        size_t withoutSpaces(size_t from, size_t to) const {
            while (to > from && text[to - 1] == L' ') --to;
            return to;
        }
    };

    float width(const Paragraph& paragraph, size_t from, size_t to, const Style& style) const {
        float total = 0;
        for (const auto& piece : paragraph.pieces(from, to, style.color))
            total += Fonts::get()->width(piece.text, piece.face, style.size, style.spacing);
        return total;
    }

    size_t lineEnd(const Paragraph& paragraph, size_t start, size_t end, const Style& style, float available) const {
        const auto fits = [&](size_t to) {
            return width(paragraph, start, paragraph.withoutSpaces(start, to), style) <= available + 0.01f;
        };
        if (fits(end)) return end;
        for (int attempt = 0; attempt < 3; ++attempt) {
            size_t best = start;
            for (size_t i = start + 1; i < end; ++i) {
                if (!paragraph.canBreak(i, style.breaks, attempt)) continue;
                if (!fits(i)) break;
                best = i;
            }
            if (best > start) return best;
        }
        return start + 1;
    }

    // Returns the position below the text.
    float text(const std::vector<Span>& spans, const Style& style, float x, float y, float available) {
        const Paragraph paragraph(spans, style.weight);
        const float lineHeight = style.size * style.lineHeight;
        for (size_t start = 0; start < paragraph.text.size(); y += lineHeight) {
            const size_t newLine = std::min(paragraph.text.find(L'\n', start), paragraph.text.size());
            const size_t end = lineEnd(paragraph, start, newLine, style, available);
            place(paragraph.pieces(start, paragraph.withoutSpaces(start, end), style.color), style, x, y, lineHeight);
            start = end == newLine ? newLine + 1 : end;
        }
        return y;
    }

    void place(const std::vector<Piece>& pieces, const Style& style, float x, float y, float lineHeight) {
        const float baseline = std::round((y + lineHeight / 2 + Fonts::get()->face(style.weight).middle * style.size) * scale_);
        x *= scale_;
        for (const auto& piece : pieces) {
            picture_.glyphs.push_back({piece.face, style.size * scale_, piece.color, {}, {}});
            x += Fonts::get()->place(piece.text, x, baseline, style.spacing * scale_, picture_.glyphs.back());
        }
    }

    float width(const std::wstring& text, const Style& style) const {
        const Paragraph paragraph({{text}}, style.weight);
        return width(paragraph, 0, paragraph.text.size(), style);
    }

    float block(const Block& block, const std::function<std::wstring()>& progressText, float y) {
        const float available = WIDTH - 2 * SIDE;
        const auto& spans = block.spans;
        switch (block.kind) {
        case Block::Kind::Text: return text(spans, TEXT_STYLE, SIDE, y, available);
        case Block::Kind::Small: return text(spans, SMALL, SIDE, y, available);
        case Block::Kind::Path: return text(spans, PATH, SIDE, y, available);
        case Block::Kind::ShortPath: {
            const auto fits = [&](const std::wstring& path) { return width(path, PATH) <= available; };
            return text({{shortenPath(spans[0].text, fits)}}, PATH, SIDE, y, available);
        }
        case Block::Kind::Rows: {
            float labels = 0;
            for (size_t i = 0; i < spans.size(); i += 2) labels = std::max(labels, width(spans[i].text, SMALL));
            const float x = SIDE + labels + LABEL_GAP;
            for (size_t i = 0; i < spans.size(); i += 2) {
                if (i) y += ROW_GAP;
                text({spans[i]}, SMALL, SIDE, y, labels);
                y = text({spans[i + 1]}, VALUE, x, y, WIDTH - SIDE - x);
            }
            return y;
        }
        case Block::Kind::Columns: {
            float widths[4]{};
            for (size_t i = 0; i < spans.size(); ++i) widths[i % 4] = std::max(widths[i % 4], width(spans[i].text, SMALL));
            const float right = WIDTH - SIDE - widths[3];
            const float x[] = {SIDE, SIDE + widths[0] + COLUMN_GAP, right - COLUMN_GAP - widths[2], right};
            for (size_t i = 0; i < spans.size(); i += 4) {
                if (i) y += ROW_GAP;
                float bottom = y;
                for (size_t j = 0; j < 4; ++j) bottom = text({spans[i + j]}, SMALL, x[j], y, widths[j]);
                y = bottom;
            }
            return y;
        }
        case Block::Kind::Progress:
            picture_.bar = {SIDE * scale_, std::round(y * scale_), available * scale_, std::round(BAR_HEIGHT * scale_)};
            return y + BAR_HEIGHT;
        default: return text({{progressText()}}, SMALL, SIDE, y, available);
        }
    }

    float choices(const std::vector<Choice>& choices, float y) {
        std::vector<float> widths;
        float links = 0, buttons = 0;
        for (const auto& choice : choices) {
            const bool isLink = choice.look == Look::Link;
            const Style style{isLink ? REGULAR : MEDIUM, BUTTON_TEXT, 1, INK};
            // The border is one pixel on each side.
            const float text = width(choice.label, style);
            widths.push_back(isLink ? text : std::max(BUTTON_MIN_WIDTH, text + 2 * (BUTTON_PADDING + 1)));
            float& total = isLink ? links : buttons;
            total += (total > 0 ? (isLink ? LINK_GAP : BUTTON_GAP) : 0) + widths.back();
        }
        const bool isOneLine = links + buttons + (links > 0 && buttons > 0 ? LINK_GAP : 0) <= WIDTH - 2 * SIDE;
        float link = SIDE, button = WIDTH - SIDE - buttons;
        const float buttonTop = isOneLine ? y : y + LINK_HEIGHT + BUTTON_GAP, linkTop = isOneLine ? y + (BUTTON_HEIGHT - LINK_HEIGHT) / 2 : y;
        for (size_t i = 0; i < choices.size(); ++i) {
            const bool isLink = choices[i].look == Look::Link;
            float& x = isLink ? link : button;
            const float left = std::floor(x * scale_), top = std::round((isLink ? linkTop : buttonTop) * scale_);
            picture_.choices.push_back({left, top, std::ceil((x + widths[i]) * scale_) - left,
                                        std::round((isLink ? LINK_HEIGHT : BUTTON_HEIGHT) * scale_)});
            x += widths[i] + (isLink ? LINK_GAP : BUTTON_GAP);
        }
        return buttonTop + BUTTON_HEIGHT;
    }

public:
    Layout(const Content& content, UINT dpi, const std::function<std::wstring()>& progressText) : scale_(dpi / 96.0f) {
        const float titleLeft = SIDE + ICON + ICON_GAP;
        picture_.iconTop = std::round((TOP + (TITLE.size * TITLE.lineHeight - ICON) / 2) * scale_);
        float y = text({{content.title}}, TITLE, titleLeft, TOP, WIDTH - SIDE - titleLeft);
        for (const auto& part : content.blocks) y = block(part, progressText, y + GAP);
        picture_.textBottom = std::ceil(y * scale_);
        if (!content.choices.empty()) y = choices(content.choices, y + FOOTER_TOP);
        picture_.height = std::ceil((y + FOOTER_BOTTOM) * scale_);
    }
    Picture take() { return std::move(picture_); }

    // The label in the middle of a button, or at the left edge of a link.
    static Glyphs label(const std::wstring& text, bool isLink, DWORD rgb, float width, float height, float scale) {
        const Weight weight = isLink ? REGULAR : MEDIUM;
        const float size = BUTTON_TEXT * scale, x = isLink ? 0 : (width - Fonts::get()->width(text, weight, size)) / 2;
        Glyphs glyphs{weight, size, rgb, {}, {}};
        Fonts::get()->place(text, x, std::round(height / 2 + Fonts::get()->face(weight).middle * size), 0, glyphs);
        return glyphs;
    }
};

// ---- Window ---------------------------------------------------------------------------------------------------------

// Everything that the window says, for screen readers and for the message box.
inline std::wstring plainText(const Content& content) {
    std::wstring result = content.title;
    for (const auto& block : content.blocks) {
        const bool hasLabels = block.kind == Block::Kind::Rows || block.kind == Block::Kind::Columns;
        for (size_t i = 0; i < block.spans.size(); ++i) {
            if (i == 0 || (hasLabels && i % 2 == 0)) result += L"\n";
            else if (hasLabels) result += L" ";
            result += block.spans[i].text;
        }
    }
    return result;
}

struct Progress {
    std::atomic<uint64_t> done{0}, total{0};
};

struct State {
    const Content& content;
    const Progress* progress;
    int result;
    UINT dpi = 96;
    Picture picture = {};
    HWND text = nullptr;
    std::vector<HWND> choices = {};
    HWND lastFocus = nullptr;
    HWND hot = nullptr;
    HWND ringed = nullptr;

    float scale() const { return dpi / 96.0f; }
    int indexOf(HWND choice) const {
        const auto found = std::find(choices.begin(), choices.end(), choice);
        return found == choices.end() ? -1 : static_cast<int>(found - choices.begin());
    }
    std::wstring progressText() const { return content.progressText(progress->done, progress->total); }
    void layout() {
        picture = Layout(content, dpi, [this] { return progressText(); }).take();
    }
    Gdiplus::RectF ring() const {
        auto rect = picture.choices[indexOf(ringed)];
        const float space = (RING_GAP + RING / 2) * scale();
        rect.Inflate(space, space);
        return rect;
    }
};

inline UINT windowDpi(HWND hwnd) {
    using Function = UINT(WINAPI*)(HWND);
    const auto getDpiForWindow =
        reinterpret_cast<Function>(reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow")));
    UINT dpi = getDpiForWindow ? getDpiForWindow(hwnd) : 0;
    if (!dpi) {
        const HDC dc = GetDC(hwnd);
        dpi = GetDeviceCaps(dc, LOGPIXELSY);
        ReleaseDC(hwnd, dc);
    }
    return dpi ? dpi : 96;
}

// The title bar has the colour of the window on Windows 11. Older versions ignore what they do not know.
inline void colorTitleBar(HWND hwnd) {
    const BOOL isDark = TRUE;
    for (const DWORD darkMode : {19, 20}) DwmSetWindowAttribute(hwnd, darkMode, &isDark, sizeof(isDark));
    const std::pair<DWORD, DWORD> colors[] = {{34, WINDOW_BORDER}, {35, BACKGROUND}, {36, DIM}};
    for (const auto& [attribute, rgb] : colors) {
        const COLORREF value = colorRef(rgb);
        DwmSetWindowAttribute(hwnd, attribute, &value, sizeof(value));
    }
}

// Gives the window the size of its content. Without a position it goes to the middle of the screen.
inline void arrange(HWND hwnd, State& state, const RECT* position = nullptr) {
    state.layout();
    if (position) SetWindowPos(hwnd, nullptr, position->left, position->top, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    const int width = static_cast<int>(std::lround(WIDTH * state.scale())), height = static_cast<int>(state.picture.height);
    // The size of the title bar can change with the size of the window.
    for (int i = 0; i < 2; ++i) {
        RECT window{}, client{};
        GetWindowRect(hwnd, &window);
        GetClientRect(hwnd, &client);
        const int fullWidth = window.right - window.left - client.right + width;
        const int fullHeight = window.bottom - window.top - client.bottom + height;
        const int x = position ? position->left : std::max(0, (GetSystemMetrics(SM_CXSCREEN) - fullWidth) / 2);
        const int y = position ? position->top : std::max(0, (GetSystemMetrics(SM_CYSCREEN) - fullHeight) / 2);
        SetWindowPos(hwnd, nullptr, x, y, fullWidth, fullHeight, SWP_NOZORDER | SWP_NOACTIVATE);
    }
    MoveWindow(state.text, 0, 0, width, static_cast<int>(state.picture.textBottom), TRUE);
    for (size_t i = 0; i < state.choices.size(); ++i) {
        const auto& rect = state.picture.choices[i];
        MoveWindow(state.choices[i], static_cast<int>(rect.X), static_cast<int>(rect.Y), static_cast<int>(rect.Width),
                   static_cast<int>(rect.Height), TRUE);
    }
    InvalidateRect(hwnd, nullptr, FALSE);
}

inline void drawText(Gdiplus::Graphics& graphics, const State& state) {
    const float scale = state.scale();
    drawIcon(graphics, state.content.icon, SIDE * scale, state.picture.iconTop, scale);
    for (const auto& glyphs : state.picture.glyphs) drawGlyphs(graphics, glyphs);
    auto bar = state.picture.bar;
    if (bar.IsEmptyArea()) return;
    fillRoundRect(graphics, bar, bar.Height / 2, TRACK);
    const uint64_t done = state.progress->done, total = state.progress->total;
    if (!done || !total) return;
    bar.Width = std::max(bar.Height, bar.Width * static_cast<float>(std::min(1.0, static_cast<double>(done) / total)));
    fillRoundRect(graphics, bar, bar.Height / 2, BAR);
}

struct ButtonColors {
    DWORD fill, hot, pressed, border, text;
};
inline void drawChoice(Gdiplus::Graphics& graphics, const Choice& choice, float width, float height, float scale, bool isHot, bool isPressed) {
    if (choice.look == Look::Link) {
        const auto glyphs = Layout::label(choice.label, true, isHot && !isPressed ? INK : MUTED, width, height, scale);
        const float thickness = std::max(1.0f, std::floor(scale));
        const Gdiplus::SolidBrush brush(color(UNDERLINE));
        graphics.FillRectangle(&brush, 0.0f, glyphs.positions[0].Y + std::round(3.5f * scale), width, thickness);
        drawGlyphs(graphics, glyphs);
        return;
    }
    const ButtonColors colors = choice.look == Look::Go       ? ButtonColors{0xe6e6ea, 0xf4f4f7, 0xcfcfd5, 0, BACKGROUND}
                                : choice.look == Look::Delete ? ButtonColors{0xc83a45, 0xd74a55, 0xad303a, 0, 0xffffff}
                                                              : ButtonColors{0x24252a, 0x2e2f35, 0x1c1d21, 0x383a41, INK};
    const DWORD fill = isPressed ? colors.pressed : isHot ? colors.hot : colors.fill;
    const float border = std::max(1.0f, std::floor(scale)), radius = RADIUS * scale;
    fillRoundRect(graphics, {0, 0, width, height}, radius, colors.border ? colors.border : fill);
    if (colors.border) fillRoundRect(graphics, {border, border, width - 2 * border, height - 2 * border}, radius - border, fill);
    drawGlyphs(graphics, Layout::label(choice.label, false, colors.text, width, height, scale));
}

// Owner drawn buttons do not report that the mouse is over them.
inline LRESULT CALLBACK choiceProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam, UINT_PTR, DWORD_PTR data) {
    auto& state = *reinterpret_cast<State*>(data);
    if (message == WM_MOUSEMOVE && state.hot != hwnd) {
        TRACKMOUSEEVENT track{sizeof(track), TME_LEAVE, hwnd, 0};
        TrackMouseEvent(&track);
        if (state.hot) InvalidateRect(state.hot, nullptr, FALSE);
        state.hot = hwnd;
        InvalidateRect(hwnd, nullptr, FALSE);
    } else if (message == WM_MOUSELEAVE && state.hot == hwnd) {
        state.hot = nullptr;
        InvalidateRect(hwnd, nullptr, FALSE);
    }
    return DefSubclassProc(hwnd, message, wParam, lParam);
}

inline bool createChildren(HWND hwnd, State& state) {
    const auto instance = GetModuleHandleW(nullptr);
    // One static control for all texts, so that screen readers can read them.
    state.text = CreateWindowExW(0, L"STATIC", plainText(state.content).c_str(), WS_CHILD | WS_VISIBLE | SS_OWNERDRAW | SS_NOPREFIX,
                                 0, 0, 0, 0, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(TEXT_ID)), instance, nullptr);
    for (const auto& choice : state.content.choices) {
        const HWND button = CreateWindowExW(0, L"BUTTON", choice.label.c_str(), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
                                            0, 0, 0, 0, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(choice.id)), instance, nullptr);
        if (!button) return false;
        SetWindowSubclass(button, choiceProc, 0, reinterpret_cast<DWORD_PTR>(&state));
        state.choices.push_back(button);
    }
    return state.text != nullptr;
}

inline LRESULT CALLBACK windowProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    if (message == WM_NCCREATE)
        SetWindowLongPtrW(hwnd, GWLP_USERDATA,
                          reinterpret_cast<LONG_PTR>(reinterpret_cast<const CREATESTRUCTW*>(lParam)->lpCreateParams));
    auto* const state = reinterpret_cast<State*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (!state) return DefWindowProcW(hwnd, message, wParam, lParam);

    switch (message) {
    case WM_CREATE:
        if (!createChildren(hwnd, *state)) return -1;
        colorTitleBar(hwnd);
        if (state->content.choices.empty()) EnableMenuItem(GetSystemMenu(hwnd, FALSE), SC_CLOSE, MF_BYCOMMAND | MF_GRAYED);
        state->dpi = windowDpi(hwnd);
        arrange(hwnd, *state);
        return 0;

    case WM_DPICHANGED:
        state->dpi = LOWORD(wParam);
        arrange(hwnd, *state, reinterpret_cast<const RECT*>(lParam));
        return 0;

    case WM_ERASEBKGND: return 1;

    case WM_PAINT: {
        PAINTSTRUCT paint{};
        const HDC dc = BeginPaint(hwnd, &paint);
        RECT client{};
        GetClientRect(hwnd, &client);
        paintBuffered(dc, client, [&](Gdiplus::Graphics& graphics) {
            if (!state->ringed) return;
            Gdiplus::GraphicsPath path;
            const Gdiplus::Pen pen(color(FOCUS), RING * state->scale());
            addRoundRect(path, state->ring(), (RADIUS + RING_GAP + RING / 2) * state->scale());
            graphics.DrawPath(&pen, &path);
        });
        EndPaint(hwnd, &paint);
        return 0;
    }

    case WM_DRAWITEM: {
        const auto& item = *reinterpret_cast<const DRAWITEMSTRUCT*>(lParam);
        if (item.hwndItem == state->text) {
            paintBuffered(item.hDC, item.rcItem, [&](Gdiplus::Graphics& graphics) { drawText(graphics, *state); });
            return TRUE;
        }
        const int index = state->indexOf(item.hwndItem);
        if (index < 0) break;
        paintBuffered(item.hDC, item.rcItem, [&](Gdiplus::Graphics& graphics) {
            drawChoice(graphics, state->content.choices[index], static_cast<float>(item.rcItem.right),
                       static_cast<float>(item.rcItem.bottom), state->scale(), state->hot == item.hwndItem,
                       (item.itemState & ODS_SELECTED) != 0);
        });
        // The ring is outside the button, so this window draws it.
        const bool hasRing = (item.itemState & ODS_FOCUS) && !(item.itemState & ODS_NOFOCUSRECT);
        if (hasRing != (state->ringed == item.hwndItem)) {
            if (hasRing) state->ringed = item.hwndItem;
            else state->ringed = nullptr;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return TRUE;
    }

    case WM_SETCURSOR: {
        const int index = state->indexOf(reinterpret_cast<HWND>(wParam));
        if (index < 0 || state->content.choices[index].look != Look::Link) break;
        SetCursor(LoadCursorW(nullptr, IDC_HAND));
        return TRUE;
    }

    case WM_SHOWWINDOW:
        if (wParam) SetFocus(GetDlgItem(hwnd, state->content.focused));
        break;

    // Windows moves the focus to the dialog itself when the user returns to it from another window.
    case WM_ACTIVATE:
        if (LOWORD(wParam) == WA_INACTIVE) state->lastFocus = GetFocus();
        break;
    case WM_SETFOCUS:
        if (IsChild(hwnd, state->lastFocus)) SetFocus(state->lastFocus);
        return 0;

    case WM_COMMAND: {
        const auto& choices = state->content.choices;
        const auto choice = std::find_if(choices.begin(), choices.end(), [&](const Choice& c) { return c.id == LOWORD(wParam); });
        if (HIWORD(wParam) != BN_CLICKED || choice == choices.end()) break;
        if (!choice->opens.empty()) {
            // What opens must not be behind this window.
            SetWindowPos(hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            ShellExecuteW(hwnd, L"open", choice->opens.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            return 0;
        }
        state->result = choice->id;
        DestroyWindow(hwnd);
        return 0;
    }

    case WM_TIMER:
        if (wParam == ANSWER_TIMER) {
            DestroyWindow(hwnd);
            return 0;
        }
        if (state->content.progressText) {
            state->layout();
            SetWindowTextW(state->text, (plainText(state->content) + L"\n" + state->progressText()).c_str());
        }
        InvalidateRect(state->text, nullptr, FALSE);
        return 0;

    case WM_CLOSE:
        if (!state->content.choices.empty()) DestroyWindow(hwnd);
        return 0;
    case WM_APP_FINISHED:
        DestroyWindow(hwnd);
        return 0;

    case WM_NCDESTROY:
        // A sent button/close message can destroy the dialog while GetMessage
        // is dispatching sent messages internally. Wake its queue so the modal
        // loop can recheck IsWindow, without posting WM_QUIT for later dialogs.
        PostThreadMessageW(GetCurrentThreadId(), WM_NULL, 0, 0);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        break;
    }
    return DefWindowProcW(hwnd, message, wParam, lParam);
}

// Null if the window cannot be created. The caller then uses a message box or none.
inline HWND open(State& state) {
    if (!Fonts::get()) return nullptr;
    const auto instance = GetModuleHandleW(nullptr);
    static const bool isRegistered = [instance] {
        WNDCLASSEXW windowClass{sizeof(windowClass)};
        windowClass.lpfnWndProc = windowProc;
        windowClass.hInstance = instance;
        windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        windowClass.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(1));
        windowClass.hbrBackground = CreateSolidBrush(colorRef(BACKGROUND));
        windowClass.lpszClassName = CLASS_NAME;
        return RegisterClassExW(&windowClass) != 0;
    }();
    if (!isRegistered) return nullptr;
    const HWND hwnd = CreateWindowExW(WS_EX_DLGMODALFRAME | (state.content.isTopMost ? WS_EX_TOPMOST : 0), CLASS_NAME,
                                      state.content.caption.c_str(), WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN,
                                      0, 0, 0, 0, nullptr, nullptr, instance, &state);
    if (!hwnd) return nullptr;
    // Focus is outlined once the user moves it with the keyboard.
    SendMessageW(hwnd, WM_CHANGEUISTATE, MAKEWPARAM(UIS_SET, UISF_HIDEFOCUS), 0);
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);
    return hwnd;
}

inline void runLoop(HWND hwnd, const State& state) {
    MSG message{};
    while (IsWindow(hwnd) && GetMessageW(&message, nullptr, 0, 0) > 0) {
        if ((message.message == WM_KEYDOWN || message.message == WM_SYSKEYDOWN) &&
            (message.hwnd == hwnd || IsChild(hwnd, message.hwnd))) {
            if (message.wParam == VK_ESCAPE) {
                SendMessageW(hwnd, WM_CLOSE, 0, 0);
                continue;
            }
            if (message.wParam == VK_RETURN) {
                const HWND focus = GetFocus();
                const int id = state.indexOf(focus) >= 0 ? GetDlgCtrlID(focus) : state.content.focused;
                SendMessageW(hwnd, WM_COMMAND, MAKEWPARAM(id, BN_CLICKED), 0);
                continue;
            }
        }
        if (!IsDialogMessageW(hwnd, &message)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
}

// The three answers of a message box, for the choices that matter most.
struct MessageBoxChoices {
    UINT buttons;
    int yes, no, cancel;
};
inline MessageBoxChoices messageBoxChoices(const Content& content) {
    const int cancel = content.cancelled;
    int yes = cancel; // The button that does what the window is for.
    for (const auto& choice : content.choices)
        if (choice.look == Look::Go || choice.look == Look::Delete) yes = choice.id;
    int no = cancel;
    for (const auto look : {Look::Link, Look::Plain})
        for (const auto& choice : content.choices)
            if (choice.look == look && choice.opens.empty() && choice.id != cancel) no = choice.id;
    const int answers = 1 + (yes != cancel) + (no != cancel);
    const UINT buttons[] = {MB_OK, MB_YESNO, MB_YESNOCANCEL};
    return {buttons[answers - 1], yes, no, cancel};
}

inline int showMessageBox(const Content& content) {
    const auto answers = messageBoxChoices(content);
    std::wstring text = plainText(content);
    const auto explain = [&](const wchar_t* name, int id) {
        const auto choice = std::find_if(content.choices.begin(), content.choices.end(), [id](const Choice& c) { return c.id == id; });
        if (choice != content.choices.end()) text += std::wstring(L"\n") + name + L": " + choice->label;
    };
    if (answers.buttons != MB_OK) {
        text += L"\n";
        explain(L"Yes", answers.yes);
        explain(L"No", answers.no);
        if (answers.buttons == MB_YESNOCANCEL) explain(L"Cancel", answers.cancel);
    }
    const UINT icon = content.icon == Icon::Bad                                      ? MB_ICONERROR
                      : content.icon == Icon::Info || content.icon == Icon::Shield ? MB_ICONWARNING
                                                                                   : MB_ICONINFORMATION;
    const UINT focused = answers.buttons != MB_OK && content.focused == answers.no ? MB_DEFBUTTON2 : MB_DEFBUTTON1;
    switch (MessageBoxW(nullptr, text.c_str(), content.caption.c_str(),
                        answers.buttons | icon | focused | (content.isTopMost ? MB_TOPMOST : 0))) {
    case IDOK:
    case IDYES: return answers.yes;
    case IDNO: return answers.no;
    default: return answers.cancel;
    }
}
} // namespace Detail

// Shows the window and returns the id of the choice. After answerMs, if that is not 0, the answer is the same as for Escape.
inline int show(const Content& content, UINT answerMs = 0) {
    Detail::State state{content, nullptr, content.cancelled};
    const HWND hwnd = Detail::open(state);
    if (!hwnd) return Detail::showMessageBox(content);
    if (answerMs) SetTimer(hwnd, Detail::ANSWER_TIMER, answerMs, nullptr);
    Detail::runLoop(hwnd, state);
    return state.result;
}

using Report = std::function<void(uint64_t done, uint64_t total)>;

// Shows the window while the work runs in another thread. An exception from the work is thrown again here.
// Without a window the work still runs.
inline void showWhile(const Content& content, const std::function<void(const Report&)>& work) {
    Detail::Progress progress;
    const Report report = [&progress](uint64_t done, uint64_t total) {
        progress.total = total;
        progress.done = done;
    };
    Detail::State state{content, &progress, content.cancelled};
    const HWND hwnd = Detail::open(state);
    std::exception_ptr failure;
    std::thread worker;
    if (hwnd) {
        try {
            worker = std::thread([&] {
                try {
                    work(report);
                } catch (...) {
                    failure = std::current_exception();
                }
                PostMessageW(hwnd, Detail::WM_APP_FINISHED, 0, 0);
            });
        } catch (const std::system_error&) {
            DestroyWindow(hwnd);
        }
    }
    if (!worker.joinable()) return work(report);
    SetTimer(hwnd, Detail::PROGRESS_TIMER, 50, nullptr);
    Detail::runLoop(hwnd, state);
    worker.join();
    if (failure) std::rethrow_exception(failure);
}

// Without this, Windows would scale the windows as blurred pictures.
inline void enableHighDpiAwareness() {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        using SetProcessDpiAwarenessContextFn = BOOL(WINAPI*)(HANDLE);
        auto setContext = reinterpret_cast<SetProcessDpiAwarenessContextFn>(
            GetProcAddress(user32, "SetProcessDpiAwarenessContext")
        );
        if (setContext) {
            const HANDLE perMonitorV2 = reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-4));
            const HANDLE perMonitor = reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-3));
            const HANDLE systemAware = reinterpret_cast<HANDLE>(static_cast<INT_PTR>(-2));
            if (setContext(perMonitorV2) || setContext(perMonitor) || setContext(systemAware)) {
                return;
            }
        }
    }

    HMODULE shcore = LoadLibraryW(L"shcore.dll");
    if (shcore) {
        using SetProcessDpiAwarenessFn = HRESULT(WINAPI*)(int);
        auto setAwareness = reinterpret_cast<SetProcessDpiAwarenessFn>(
            GetProcAddress(shcore, "SetProcessDpiAwareness")
        );
        if (setAwareness) {
            const int PROCESS_PER_MONITOR_DPI_AWARE = 2;
            const int PROCESS_SYSTEM_DPI_AWARE = 1;
            if (SUCCEEDED(setAwareness(PROCESS_PER_MONITOR_DPI_AWARE)) ||
                SUCCEEDED(setAwareness(PROCESS_SYSTEM_DPI_AWARE))) {
                FreeLibrary(shcore);
                return;
            }
        }
        FreeLibrary(shcore);
    }

    SetProcessDPIAware();
}
} // namespace InstallerWindow
