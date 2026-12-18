// @category GKBitworks
// Import a converted xdf2a2l A2L into the open Ghidra program while preserving
// existing reverse-engineering research.
//
// Usage (headless postScript):
//   ImportXdfA2L.java <converted.a2l> [out.tsv] [--overwrite] [--namespace=<name>] [--no-bookmarks]
//
// Usage (Ghidra GUI Script Manager):
//   Run with no arguments; prompts for the A2L file and overwrite preference.
//
// For every CHARACTERISTIC / AXIS_PTS in the A2L this script:
//   * creates a Ghidra label (SourceType.IMPORTED, never demoting USER_DEFINED
//     primary labels and idempotent on re-run),
//   * creates a typed scalar, 1-D array, or 2-D array (ROW_DIR / COLUMN_DIR)
//     using Ghidra's architecture-independent fixed-width built-in data types
//     (8/16/32/64-bit signed/unsigned, float32/float64) with per-object
//     endianness preserved,
//   * NEVER overwrites disassembled Instructions, and preserves existing
//     user-defined Data by default (opt-in --overwrite replaces Data only),
//   * appends a non-destructive PLATE comment carrying the original XDF title,
//     group/category, dimensions, cross-linked axis addresses / table users,
//     A2L element type, byte order, unit, LINEAR scaling, limits, and a live
//     decoded physical-value preview read from program memory,
//   * adds navigable NOTE bookmarks grouped by A2L GROUP category.
//
// PROVENANCE: the A2L is converted from a community XDF; it is NOT
// manufacturer-original. Every comment written here says so.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DoubleDataType;
import ghidra.program.model.data.EndianSettingsDefinition;
import ghidra.program.model.data.FloatDataType;
import ghidra.program.model.data.QWordDataType;
import ghidra.program.model.data.SignedByteDataType;
import ghidra.program.model.data.SignedDWordDataType;
import ghidra.program.model.data.SignedQWordDataType;
import ghidra.program.model.data.SignedWordDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CodeUnitIterator;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class ImportXdfA2L extends GhidraScript {

    // ---- single-pass string-aware lexer (mirrors xdf2a2l/roundtrip.py) ----
    private static final Pattern LEXER = Pattern.compile(
        "(\"(?:[^\"\\\\]|\\\\.)*\")|(/\\*.*?\\*/)|(//[^\\r\\n]*)|(/\\*)|(\")|([^\\s]+)",
        Pattern.DOTALL);

    // ---- parsed A2L model ----
    static class CompuVtab {
        String name, longid = "", kind = "";
        Map<Long, String> entries = new LinkedHashMap<>();
        String defaultValue;
    }

    static class CompuMethod {
        String kind = "IDENTICAL";
        double a = 1.0, b = 0.0;
        String unit = "";
        String compuTabRef;
    }

    static class RecordLayout {
        String datatype;       // FNC_VALUES datatype
        String direction;      // ROW_DIR | COLUMN_DIR
        String axisDatatype;   // AXIS_PTS_* datatype
        String axisDirection;  // INDEX_INCR | INDEX_DECR
    }

    static class AxisPts {
        String name, longid = "", deposit, conversion;
        long address;
        int count;
        Double lower, upper;
        String byteOrder = "MSB_FIRST";
    }

    static class AxisDescr {
        String attribute;
        String conversion;
        int maxAxisPoints;
        Double lower, upper;
        String axisPtsRef;
    }

    static class Characteristic {
        String name, longid, ctype, deposit, conversion;
        String byteOrder = "MSB_FIRST";
        long address;
        Double lower, upper;
        Long bitMask;
        boolean discrete;
        List<AxisDescr> axes = new ArrayList<>();
    }

    private boolean overwriteData = false;
    private boolean createBookmarks = true;
    private String targetNamespaceName = null;
    private Namespace targetNamespace = null;

    private String defaultByteOrder = "MSB_FIRST";
    private final Map<String, CompuMethod> compu = new LinkedHashMap<>();
    private final Map<String, CompuVtab> compuVtabs = new LinkedHashMap<>();
    private final Map<String, RecordLayout> layouts = new LinkedHashMap<>();
    private final Map<String, AxisPts> axisPts = new LinkedHashMap<>();
    private final List<Characteristic> chars = new ArrayList<>();
    private final Map<String, List<String>> charGroups = new LinkedHashMap<>();
    private final Map<String, List<String>> axisUsers = new LinkedHashMap<>();
    private final List<String[]> tsv = new ArrayList<>();

    private int nLabel, nData, nDataPreserved, nCodeSkipped, nOobSkipped, nComment, nBookmark, nWarn;

    // token cursor
    private List<String> tok;
    private int pos;

    @Override
    public void run() throws Exception {
        String a2lPath = null;
        String tsvPath = null;

        String[] args = getScriptArgs();
        List<String> positional = new ArrayList<>();
        for (String arg : args) {
            if ("--overwrite".equals(arg)) {
                overwriteData = true;
            } else if ("--no-bookmarks".equals(arg)) {
                createBookmarks = false;
            } else if (arg.startsWith("--namespace=")) {
                targetNamespaceName = arg.substring("--namespace=".length()).trim();
            } else if (arg.startsWith("--")) {
                throw new IllegalArgumentException("Unknown option: " + arg);
            } else {
                positional.add(arg);
            }
        }

        if (!positional.isEmpty()) {
            a2lPath = positional.get(0);
            if (positional.size() > 1) {
                tsvPath = positional.get(1);
            }
        } else if (!isRunningHeadless()) {
            File chosen = askFile("Select xdf2a2l converted A2L file", "Import");
            a2lPath = chosen.getAbsolutePath();
            overwriteData = !askYesNo(
                "Preserve existing defined data?",
                "Keep existing user-defined data types at conflicting addresses?\n"
                    + "(Yes = safe/non-destructive [recommended]; No = overwrite conflicting data items.\n"
                    + "Disassembled instructions are NEVER overwritten.)");
        } else {
            throw new IllegalArgumentException(
                "usage: ImportXdfA2L.java <converted.a2l> [out.tsv] "
                    + "[--overwrite] [--namespace=<name>] [--no-bookmarks]");
        }

        if (targetNamespaceName != null && !targetNamespaceName.isEmpty()) {
            targetNamespace = getOrCreateNamespace(targetNamespaceName);
        }

        println("A2LIMPORT program=" + currentProgram.getName()
                + " sha256=" + currentProgram.getExecutableSHA256()
                + " language=" + currentProgram.getLanguageID()
                + " mode=" + (overwriteData ? "overwrite-data" : "preserve-existing"));

        String text = new String(Files.readAllBytes(Paths.get(a2lPath)), StandardCharsets.ISO_8859_1);
        parseAll(tokenize(text));
        indexAxisUsers();

        println("A2LIMPORT parsed: " + chars.size() + " CHARACTERISTIC, "
                + axisPts.size() + " AXIS_PTS, " + compu.size() + " COMPU_METHOD, "
                + layouts.size() + " RECORD_LAYOUT, " + charGroups.size() + " grouped-chars");

        for (Characteristic ch : chars) {
            importCharacteristic(ch);
        }
        for (AxisPts ap : axisPts.values()) {
            importAxisPts(ap);
        }

        println("A2LIMPORT DONE labels=" + nLabel + " data=" + nData
                + " preserved=" + nDataPreserved
                + " code_skipped=" + nCodeSkipped
                + " oob_skipped=" + nOobSkipped
                + " comments=" + nComment
                + " bookmarks=" + nBookmark
                + " warnings=" + nWarn);

        if (tsvPath != null) {
            writeTsv(tsvPath);
        }
    }

    private Namespace getOrCreateNamespace(String name) throws Exception {
        SymbolTable st = currentProgram.getSymbolTable();
        Namespace global = currentProgram.getGlobalNamespace();
        Namespace existing = st.getNamespace(name, global);
        if (existing != null) {
            return existing;
        }
        return st.createNameSpace(global, name, SourceType.IMPORTED);
    }

    private void indexAxisUsers() {
        for (Characteristic ch : chars) {
            for (AxisDescr ad : ch.axes) {
                if (ad.axisPtsRef != null && !ad.axisPtsRef.isEmpty()) {
                    axisUsers.computeIfAbsent(ad.axisPtsRef, k -> new ArrayList<>()).add(ch.name);
                }
            }
        }
    }

    // ---- tokenizer / cursor ----
    private static List<String> tokenize(String text) {
        List<String> out = new ArrayList<>();
        Matcher m = LEXER.matcher(text);
        while (m.find()) {
            if (m.group(4) != null) {
                throw new IllegalStateException("Unterminated /* block comment in A2L");
            }
            if (m.group(5) != null) {
                throw new IllegalStateException("Unterminated string literal in A2L");
            }
            if (m.group(1) != null) {
                out.add(m.group(1));
            } else if (m.group(6) != null) {
                out.add(m.group(6));
            }
        }
        return out;
    }

    private String peek(int off) {
        int i = pos + off;
        return i < tok.size() ? tok.get(i) : null;
    }

    private String peek() {
        return peek(0);
    }

    private String advance() {
        if (pos >= tok.size()) {
            throw new IllegalStateException("Unexpected end of A2L token stream");
        }
        return tok.get(pos++);
    }

    private boolean atEnd() {
        return pos >= tok.size();
    }

    private void consumeEnd(String expected) {
        advance(); // /end
        String actual = advance();
        if (!expected.equals(actual)) {
            throw new IllegalStateException("Expected /end " + expected + ", got /end " + actual);
        }
    }

    // ---- top-level parse ----
    private void parseAll(List<String> tokens) {
        this.tok = tokens;
        this.pos = 0;
        List<String> openContainers = new ArrayList<>();
        while (!atEnd()) {
            String t = peek();
            if ("/begin".equals(t)) {
                advance();
                String otype = peek();
                if (otype == null) {
                    throw new IllegalStateException("Dangling /begin at end of A2L");
                }
                switch (otype) {
                    case "MOD_COMMON":     parseModCommon(); break;
                    case "CHARACTERISTIC": parseCharacteristic(); break;
                    case "AXIS_PTS":       parseAxisPts(); break;
                    case "COMPU_METHOD":   parseCompuMethod(); break;
                    case "COMPU_VTAB":     parseCompuVtab(); break;
                    case "RECORD_LAYOUT":  parseRecordLayout(); break;
                    case "GROUP":          parseGroup(); break;
                    case "PROJECT":
                    case "MODULE":
                        advance();
                        openContainers.add(otype);
                        if (!atEnd() && !"/begin".equals(peek())) {
                            advance(); // name
                        }
                        if (!atEnd() && !"/begin".equals(peek()) && peek().startsWith("\"")) {
                            advance(); // LongIdentifier
                        }
                        break;
                    default:
                        skipBlock();
                        break;
                }
            } else if ("/end".equals(t)) {
                advance();
                String endType = advance();
                if (openContainers.isEmpty() || !openContainers.get(openContainers.size() - 1).equals(endType)) {
                    throw new IllegalStateException("Unexpected /end " + endType);
                }
                openContainers.remove(openContainers.size() - 1);
            } else {
                advance();
            }
        }
        if (!openContainers.isEmpty()) {
            throw new IllegalStateException("Unterminated A2L block(s): " + openContainers);
        }
    }

    private void skipBlock() {
        String otype = advance();
        int depth = 1;
        while (!atEnd() && depth > 0) {
            String t = advance();
            if ("/begin".equals(t)) {
                depth++;
                if (!atEnd()) {
                    advance();
                }
            } else if ("/end".equals(t)) {
                depth--;
                if (!atEnd()) {
                    advance();
                }
            }
        }
        if (depth != 0) {
            throw new IllegalStateException("Unterminated /begin " + otype + " block");
        }
    }

    private void parseModCommon() {
        advance(); // MOD_COMMON
        boolean closed = false;
        while (!atEnd()) {
            String t = peek();
            if ("BYTE_ORDER".equals(t)) {
                advance();
                defaultByteOrder = advance();
            } else if ("/end".equals(t)) {
                consumeEnd("MOD_COMMON");
                closed = true;
                break;
            } else {
                advance();
            }
        }
        if (!closed) {
            throw new IllegalStateException("Unterminated /begin MOD_COMMON");
        }
    }

    private void parseCharacteristic() {
        advance();
        Characteristic ch = new Characteristic();
        ch.byteOrder = defaultByteOrder;
        ch.name = advance();
        ch.longid = unquote(advance());
        ch.ctype = advance();
        ch.address = toInt(advance());
        ch.deposit = advance();
        advance();                 // maxDiff
        ch.conversion = advance();
        Double[] lim = readOptionalLimits();
        ch.lower = lim[0];
        ch.upper = lim[1];
        boolean closed = false;
        while (!atEnd()) {
            String t = peek();
            if ("/begin".equals(t) && "AXIS_DESCR".equals(peek(1))) {
                advance();
                ch.axes.add(parseAxisDescr());
            } else if ("FORMAT".equals(t)) {
                advance(); advance();
            } else if ("BIT_MASK".equals(t)) {
                advance(); ch.bitMask = toUnsignedLong(advance());
            } else if ("DISCRETE".equals(t)) {
                advance(); ch.discrete = true;
            } else if ("BYTE_ORDER".equals(t)) {
                advance(); ch.byteOrder = advance();
            } else if ("/end".equals(t)) {
                consumeEnd("CHARACTERISTIC");
                closed = true;
                break;
            } else {
                advance();
            }
        }
        if (!closed) {
            throw new IllegalStateException("Unterminated /begin CHARACTERISTIC " + ch.name);
        }
        chars.add(ch);
    }

    private AxisDescr parseAxisDescr() {
        advance();
        AxisDescr ad = new AxisDescr();
        ad.attribute = advance();
        advance();                 // inputQuantity
        ad.conversion = advance();
        ad.maxAxisPoints = (int) toInt(advance());
        Double[] lim = readOptionalLimits();
        ad.lower = lim[0];
        ad.upper = lim[1];
        boolean closed = false;
        while (!atEnd()) {
            String t = peek();
            if ("AXIS_PTS_REF".equals(t)) {
                advance();
                ad.axisPtsRef = advance();
            } else if ("FIX_AXIS_PAR_DIST".equals(t)) {
                advance(); advance(); advance(); advance();
            } else if ("/end".equals(t)) {
                consumeEnd("AXIS_DESCR");
                closed = true;
                break;
            } else {
                advance();
            }
        }
        if (!closed) {
            throw new IllegalStateException("Unterminated /begin AXIS_DESCR");
        }
        return ad;
    }

    private void parseAxisPts() {
        advance();
        AxisPts ap = new AxisPts();
        ap.byteOrder = defaultByteOrder;
        ap.name = advance();
        ap.longid = unquote(advance());
        ap.address = toInt(advance());
        advance();                 // inputQuantity
        ap.deposit = advance();
        advance();                 // maxDiff
        ap.conversion = advance();
        ap.count = (int) toInt(advance());
        Double[] lim = readOptionalLimits();
        ap.lower = lim[0];
        ap.upper = lim[1];
        boolean closed = false;
        while (!atEnd()) {
            String t = peek();
            if ("BYTE_ORDER".equals(t)) {
                advance(); ap.byteOrder = advance();
            } else if ("FORMAT".equals(t)) {
                advance(); advance();
            } else if ("/end".equals(t)) {
                consumeEnd("AXIS_PTS");
                closed = true;
                break;
            } else {
                advance();
            }
        }
        if (!closed) {
            throw new IllegalStateException("Unterminated /begin AXIS_PTS " + ap.name);
        }
        axisPts.put(ap.name, ap);
    }

    private void parseCompuMethod() {
        advance();
        CompuMethod cm = new CompuMethod();
        String name = advance();
        unquote(advance());        // longid
        cm.kind = advance();
        unquote(advance());        // format
        cm.unit = unquote(advance());
        boolean closed = false;
        while (!atEnd()) {
            String t = peek();
            if ("COEFFS_LINEAR".equals(t)) {
                advance();
                cm.a = toFloat(advance());
                cm.b = toFloat(advance());
            } else if ("COMPU_TAB_REF".equals(t)) {
                advance();
                cm.compuTabRef = advance();
            } else if ("/end".equals(t)) {
                consumeEnd("COMPU_METHOD");
                closed = true;
                break;
            } else {
                advance();
            }
        }
        if (!closed) {
            throw new IllegalStateException("Unterminated /begin COMPU_METHOD " + name);
        }
        compu.put(name, cm);
    }

    private void parseCompuVtab() {
        advance(); // COMPU_VTAB
        CompuVtab vt = new CompuVtab();
        vt.name = advance();
        vt.longid = unquote(advance());
        vt.kind = advance();
        toInt(advance()); // numberValuePairs
        boolean closed = false;
        while (!atEnd()) {
            String t = peek();
            if ("DEFAULT_VALUE".equals(t)) {
                advance();
                vt.defaultValue = unquote(advance());
            } else if ("/end".equals(t)) {
                consumeEnd("COMPU_VTAB");
                closed = true;
                break;
            } else if (isNumber(t)) {
                long inVal = toInt(advance());
                String outStr = unquote(advance());
                vt.entries.put(inVal, outStr);
            } else {
                advance();
            }
        }
        if (!closed) {
            throw new IllegalStateException("Unterminated /begin COMPU_VTAB " + vt.name);
        }
        compuVtabs.put(vt.name, vt);
    }

    private void parseRecordLayout() {
        advance();
        String name = advance();
        RecordLayout rl = new RecordLayout();
        boolean closed = false;
        while (!atEnd()) {
            String t = peek();
            if ("FNC_VALUES".equals(t)) {
                advance(); advance();            // keyword, index
                rl.datatype = advance();
                rl.direction = advance();
                advance();                       // address mode (DIRECT)
            } else if ("AXIS_PTS_X".equals(t) || "AXIS_PTS_Y".equals(t) || "AXIS_PTS_Z".equals(t)) {
                advance(); advance();            // keyword, index
                rl.axisDatatype = advance();
                rl.axisDirection = advance();    // INDEX_INCR | INDEX_DECR
                advance();                       // address mode (DIRECT)
            } else if ("/end".equals(t)) {
                consumeEnd("RECORD_LAYOUT");
                closed = true;
                break;
            } else {
                advance();
            }
        }
        if (!closed) {
            throw new IllegalStateException("Unterminated /begin RECORD_LAYOUT " + name);
        }
        layouts.put(name, rl);
    }

    private void parseGroup() {
        advance(); // GROUP
        String name = advance();
        String longid = unquote(advance());
        String display = (longid != null && !longid.trim().isEmpty()) ? longid.trim() : name;
        boolean closed = false;
        while (!atEnd()) {
            String t = peek();
            if ("/begin".equals(t) && "REF_CHARACTERISTIC".equals(peek(1))) {
                advance(); // /begin
                advance(); // REF_CHARACTERISTIC
                while (!atEnd() && !"/end".equals(peek())) {
                    String ref = advance();
                    charGroups.computeIfAbsent(ref, k -> new ArrayList<>()).add(display);
                }
                if (atEnd()) {
                    throw new IllegalStateException("Unterminated /begin REF_CHARACTERISTIC in GROUP " + name);
                }
                consumeEnd("REF_CHARACTERISTIC");
            } else if ("/begin".equals(t)) {
                advance();
                skipBlock();
            } else if ("/end".equals(t)) {
                consumeEnd("GROUP");
                closed = true;
                break;
            } else {
                advance();
            }
        }
        if (!closed) {
            throw new IllegalStateException("Unterminated /begin GROUP " + name);
        }
    }

    private Double[] readOptionalLimits() {
        List<Double> vals = new ArrayList<>();
        while (vals.size() < 2) {
            String t = peek();
            if (!isNumber(t)) {
                break;
            }
            vals.add(toFloat(advance()));
        }
        Double lo = vals.size() >= 1 ? vals.get(0) : null;
        Double hi = vals.size() >= 2 ? vals.get(1) : null;
        return new Double[]{lo, hi};
    }

    // ---- scalar helpers ----
    private static String unquote(String t) {
        if (t != null && t.length() >= 2 && t.charAt(0) == '"' && t.charAt(t.length() - 1) == '"') {
            return t.substring(1, t.length() - 1).replace("\\\"", "\"").replace("\\\\", "\\");
        }
        return t;
    }

    private static long toInt(String t) {
        try {
            if (t.startsWith("0x") || t.startsWith("0X")) {
                return Long.parseLong(t.substring(2), 16);
            }
            return Long.parseLong(t);
        } catch (NumberFormatException e) {
            return (long) Double.parseDouble(t);
        }
    }

    private static long toUnsignedLong(String t) {
        if (t.startsWith("0x") || t.startsWith("0X")) {
            return Long.parseUnsignedLong(t.substring(2), 16);
        }
        return Long.parseUnsignedLong(t);
    }

    private static double toFloat(String t) {
        return Double.parseDouble(t);
    }

    private static boolean isNumber(String t) {
        if (t == null) {
            return false;
        }
        try {
            double v = Double.parseDouble(t);
            return Double.isFinite(v);
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static String cleanTsv(String s) {
        if (s == null) {
            return "";
        }
        return s.replace("\t", " ").replace("\r", " ").replace("\n", " ");
    }

    private static String fmtNum(double v) {
        if (Double.isNaN(v)) {
            return "NaN";
        }
        if (Double.isInfinite(v)) {
            return v > 0 ? "+Inf" : "-Inf";
        }
        if (v == Math.rint(v) && Math.abs(v) < 1e12) {
            return String.format(Locale.US, "%.1f", v);
        }
        return String.format(Locale.US, "%.6g", v);
    }

    // ---- architecture-independent fixed-width Ghidra DataType resolution ----
    private DataType resolveA2LType(String dt) {
        if (dt == null) {
            return null;
        }
        switch (dt) {
            case "UBYTE":        return ByteDataType.dataType;
            case "SBYTE":        return SignedByteDataType.dataType;
            case "UWORD":        return WordDataType.dataType;
            case "SWORD":        return SignedWordDataType.dataType;
            case "ULONG":        return DWordDataType.dataType;
            case "SLONG":        return SignedDWordDataType.dataType;
            case "A_UINT64":     return QWordDataType.dataType;
            case "A_INT64":      return SignedQWordDataType.dataType;
            case "FLOAT32_IEEE": return FloatDataType.dataType;
            case "FLOAT64_IEEE": return DoubleDataType.dataType;
            default:             return null;
        }
    }

    private DataType buildCharacteristicDataType(Characteristic ch, DataType elemDt, String direction) {
        if (elemDt == null) {
            return null;
        }
        int elemLen = elemDt.getLength();
        if ("MAP".equals(ch.ctype) && ch.axes.size() == 2) {
            int cols = Math.max(1, ch.axes.get(0).maxAxisPoints); // X-axis
            int rows = Math.max(1, ch.axes.get(1).maxAxisPoints); // Y-axis
            if ("COLUMN_DIR".equals(direction)) {
                // COLUMN_DIR: Y increments fastest -> elem[cols][rows]
                DataType inner = new ArrayDataType(elemDt, rows, elemLen);
                return new ArrayDataType(inner, cols, rows * elemLen);
            }
            // ROW_DIR: X increments fastest -> elem[rows][cols]
            DataType inner = new ArrayDataType(elemDt, cols, elemLen);
            return new ArrayDataType(inner, rows, cols * elemLen);
        }
        long elemCount = 1;
        for (AxisDescr ad : ch.axes) {
            elemCount *= Math.max(1, ad.maxAxisPoints);
        }
        if (elemCount > 1) {
            return new ArrayDataType(elemDt, (int) elemCount, elemLen);
        }
        return elemDt;
    }

    private void applyByteOrder(Data created, String a2lByteOrder) {
        if (created == null || a2lByteOrder == null) {
            return;
        }
        boolean wantBigEndian = "MSB_FIRST".equals(a2lByteOrder);
        boolean progBigEndian = currentProgram.getLanguage().isBigEndian();
        if (wantBigEndian != progBigEndian) {
            try {
                EndianSettingsDefinition.DEF.setBigEndian(created, wantBigEndian);
            } catch (Exception ignored) {
            }
        }
    }

    // ---- live physical-value preview from Ghidra Memory ----
    private Double decodeOneRaw(Address addr, String a2lType, String byteOrder) {
        if (a2lType == null) {
            return null;
        }
        Memory mem = currentProgram.getMemory();
        int size;
        switch (a2lType) {
            case "UBYTE": case "SBYTE": size = 1; break;
            case "UWORD": case "SWORD": size = 2; break;
            case "ULONG": case "SLONG": case "FLOAT32_IEEE": size = 4; break;
            case "A_UINT64": case "A_INT64": case "FLOAT64_IEEE": size = 8; break;
            default: return null;
        }
        byte[] buf = new byte[size];
        try {
            if (mem.getBytes(addr, buf) != size) {
                return null;
            }
        } catch (Exception ex) {
            return null;
        }
        ByteBuffer bb = ByteBuffer.wrap(buf).order(
            "MSB_LAST".equals(byteOrder) ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN);
        switch (a2lType) {
            case "UBYTE":        return (double) (bb.get() & 0xFF);
            case "SBYTE":        return (double) bb.get();
            case "UWORD":        return (double) (bb.getShort() & 0xFFFF);
            case "SWORD":        return (double) bb.getShort();
            case "ULONG":        return (double) (bb.getInt() & 0xFFFFFFFFL);
            case "SLONG":        return (double) bb.getInt();
            case "A_UINT64":     return (double) bb.getLong();
            case "A_INT64":      return (double) bb.getLong();
            case "FLOAT32_IEEE": return (double) bb.getFloat();
            case "FLOAT64_IEEE": return bb.getDouble();
            default:             return null;
        }
    }

    private Long decodeOneRawBits(Address addr, String a2lType, String byteOrder) {
        if (a2lType == null) {
            return null;
        }
        Memory mem = currentProgram.getMemory();
        int size;
        switch (a2lType) {
            case "UBYTE": case "SBYTE": size = 1; break;
            case "UWORD": case "SWORD": size = 2; break;
            case "ULONG": case "SLONG": size = 4; break;
            case "A_UINT64": case "A_INT64": size = 8; break;
            default: return null;
        }
        byte[] buf = new byte[size];
        try {
            if (mem.getBytes(addr, buf) != size) {
                return null;
            }
        } catch (Exception ex) {
            return null;
        }
        ByteBuffer bb = ByteBuffer.wrap(buf).order(
            "MSB_LAST".equals(byteOrder) ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN);
        switch (a2lType) {
            case "UBYTE": case "SBYTE": return (long) (bb.get() & 0xFF);
            case "UWORD": case "SWORD": return (long) (bb.getShort() & 0xFFFF);
            case "ULONG": case "SLONG": return bb.getInt() & 0xFFFFFFFFL;
            case "A_UINT64": case "A_INT64": return bb.getLong();
            default: return null;
        }
    }

    private String previewFlagValue(
            Address base, String a2lType, String byteOrder, CompuMethod cm, long bitMask) {
        if (bitMask == 0L) {
            return "";
        }
        Long rawBits = decodeOneRawBits(base, a2lType, byteOrder);
        if (rawBits == null) {
            return "";
        }
        int shift = Long.numberOfTrailingZeros(bitMask);
        long extracted = (rawBits & bitMask) >>> shift;
        String maskHex = "0x" + Long.toHexString(bitMask).toUpperCase(Locale.US);
        String rawHex = "0x" + Long.toHexString(rawBits).toUpperCase(Locale.US);
        if (cm != null && "TAB_VERB".equals(cm.kind) && cm.compuTabRef != null) {
            CompuVtab vt = compuVtabs.get(cm.compuTabRef);
            if (vt != null) {
                String verbal = vt.entries.get(extracted);
                if (verbal == null) {
                    verbal = vt.defaultValue;
                }
                if (verbal != null) {
                    return "value=" + verbal + " (bit=" + extracted + ", mask=" + maskHex + ", raw=" + rawHex + ")";
                }
            }
        }
        double a = cm != null ? cm.a : 1.0;
        double b = cm != null ? cm.b : 0.0;
        double phys = a * extracted + b;
        return "value=" + fmtNum(phys) + " (bits=" + extracted + ", mask=" + maskHex + ", raw=" + rawHex + ")";
    }

    private String previewMemoryValues(
            Address base, String a2lType, String byteOrder, CompuMethod cm,
            long count, boolean isAxis, boolean indexDecr) {
        if (a2lType == null || count < 1) {
            return "";
        }
        DataType dt = resolveA2LType(a2lType);
        if (dt == null) {
            return "";
        }
        int elemSize = dt.getLength();
        double a = cm != null ? cm.a : 1.0;
        double b = cm != null ? cm.b : 0.0;
        String unitSuffix = (cm != null && !cm.unit.isEmpty()) ? (" " + cm.unit) : "";

        if (count == 1) {
            Double raw = decodeOneRaw(base, a2lType, byteOrder);
            if (raw == null) {
                return "";
            }
            double phys = a * raw + b;
            return "value=" + fmtNum(phys) + unitSuffix + " (raw=" + fmtNum(raw) + ")";
        }

        if (isAxis) {
            long firstIdx = indexDecr ? (count - 1) : 0;
            long lastIdx = indexDecr ? 0 : (count - 1);
            Double firstRaw = decodeOneRaw(base.add(firstIdx * elemSize), a2lType, byteOrder);
            Double lastRaw = decodeOneRaw(base.add(lastIdx * elemSize), a2lType, byteOrder);
            if (firstRaw == null || lastRaw == null) {
                return "";
            }
            return "points=" + fmtNum(a * firstRaw + b) + ".." + fmtNum(a * lastRaw + b) + unitSuffix;
        }

        long limit = Math.min(count, 4096L);
        double minVal = Double.POSITIVE_INFINITY;
        double maxVal = Double.NEGATIVE_INFINITY;
        boolean any = false;
        for (long i = 0; i < limit; i++) {
            Double raw = decodeOneRaw(base.add(i * elemSize), a2lType, byteOrder);
            if (raw == null || !Double.isFinite(raw)) {
                continue;
            }
            double phys = a * raw + b;
            if (Double.isFinite(phys)) {
                if (phys < minVal) minVal = phys;
                if (phys > maxVal) maxVal = phys;
                any = true;
            }
        }
        if (!any) {
            return "";
        }
        return "range=" + fmtNum(minVal) + ".." + fmtNum(maxVal) + unitSuffix;
    }

    // ---- safe range/conflict inspection ----
    private boolean rangeInMemory(Address start, int byteLength) {
        Memory mem = currentProgram.getMemory();
        if (!mem.contains(start)) {
            return false;
        }
        if (byteLength <= 1) {
            return true;
        }
        try {
            Address end = start.add(byteLength - 1);
            return mem.contains(start, end);
        } catch (Exception ex) {
            return false;
        }
    }

    private boolean rangeHasInstructions(Address start, int byteLength) {
        Listing listing = currentProgram.getListing();
        if (listing.getInstructionContaining(start) != null) {
            return true;
        }
        Address end = byteLength > 1 ? start.add(byteLength - 1) : start;
        CodeUnitIterator it = listing.getCodeUnits(new AddressSet(start, end), true);
        while (it.hasNext()) {
            CodeUnit cu = it.next();
            if (cu instanceof Instruction) {
                return true;
            }
        }
        return false;
    }

    private String placeTypedDataSafe(Address start, DataType targetType, String byteOrder, String itemName) {
        int len = Math.max(1, targetType.getLength());
        if (rangeHasInstructions(start, len)) {
            nCodeSkipped++;
            nWarn++;
            println("A2LIMPORT (code-conflict) WARN " + itemName + " @" + start
                    + " (" + len + "B): overlaps disassembled instructions; preserved code");
            return "skipped_code_conflict";
        }

        Listing listing = currentProgram.getListing();
        Address end = start.add(len - 1);

        // Check whether existing defined data already matches cleanly (idempotent re-run / shared axis).
        Data existingAtStart = listing.getDefinedDataAt(start);
        if (existingAtStart != null && existingAtStart.getLength() == len) {
            boolean otherConflict = false;
            CodeUnitIterator it = listing.getCodeUnits(new AddressSet(start, end), true);
            while (it.hasNext()) {
                CodeUnit cu = it.next();
                if (cu instanceof Data && ((Data) cu).isDefined()
                        && !cu.getMinAddress().equals(start)) {
                    otherConflict = true;
                    break;
                }
            }
            if (!otherConflict) {
                nData++;
                return "existing_compatible";
            }
        }

        // Check for any overlapping defined data in [start, end] (including one starting before start).
        boolean hasExistingData = false;
        Data containing = listing.getDefinedDataContaining(start);
        if (containing != null) {
            hasExistingData = true;
        } else {
            CodeUnitIterator it = listing.getCodeUnits(new AddressSet(start, end), true);
            while (it.hasNext()) {
                CodeUnit cu = it.next();
                if (cu instanceof Data && ((Data) cu).isDefined()) {
                    hasExistingData = true;
                    break;
                }
            }
        }

        if (hasExistingData && !overwriteData) {
            nDataPreserved++;
            println("A2LIMPORT (preserve) INFO " + itemName + " @" + start
                    + ": existing defined data preserved (pass --overwrite to replace)");
            return "preserved_existing_data";
        }

        try {
            if (hasExistingData) {
                // Listing.clearCodeUnits endAddr is INCLUSIVE: use length - 1 so
                // adjacent data items/instructions are never wiped.
                listing.clearCodeUnits(start, end, false);
            }
            Data created = createData(start, targetType);
            applyByteOrder(created, byteOrder);
            nData++;
            return "imported";
        } catch (Exception ex) {
            nWarn++;
            println("A2LIMPORT (data) WARN " + itemName + " @" + start + ": "
                    + ex.getClass().getSimpleName() + ": " + ex.getMessage());
            return "data_failed";
        }
    }

    // ---- import ----
    private void importCharacteristic(Characteristic ch) throws Exception {
        Address a = toAddr(ch.address);
        RecordLayout rl = layouts.get(ch.deposit);
        CompuMethod cm = compu.get(ch.conversion);
        String elemType = rl != null ? rl.datatype : null;
        String direction = rl != null ? rl.direction : "ROW_DIR";

        long elemCount = 1;
        for (AxisDescr ad : ch.axes) {
            elemCount *= Math.max(1, ad.maxAxisPoints);
        }
        if (elemCount < 1) {
            elemCount = 1;
        }

        DataType elemDt = resolveA2LType(elemType);
        DataType targetDt = buildCharacteristicDataType(ch, elemDt, direction);
        int expectedBytes = targetDt != null ? targetDt.getLength() : 0;

        List<String> groups = charGroups.get(ch.name);
        String groupStr = (groups != null && !groups.isEmpty()) ? String.join(", ", groups) : "";

        String maskCol = ch.bitMask != null
                ? ("0x" + Long.toHexString(ch.bitMask).toUpperCase(Locale.US)) : "";

        if (!rangeInMemory(a, Math.max(1, expectedBytes))) {
            nOobSkipped++;
            nWarn++;
            println("A2LIMPORT (bounds) WARN " + ch.name + " @" + a
                    + " (" + expectedBytes + "B): outside program memory");
            tsv.add(new String[]{"CHARACTERISTIC", Long.toHexString(ch.address), cleanTsv(ch.name),
                    cleanTsv(ch.longid), cleanTsv(ch.ctype), String.valueOf(elemCount),
                    cleanTsv(String.valueOf(elemType)), cleanTsv(ch.byteOrder),
                    cleanTsv(cm != null ? cm.unit : ""),
                    cleanTsv(cm != null ? cm.a + "/" + cm.b : ""),
                    ch.lower != null ? String.valueOf(ch.lower) : "",
                    ch.upper != null ? String.valueOf(ch.upper) : "",
                    String.valueOf(expectedBytes), "skipped_out_of_bounds", cleanTsv(groupStr), maskCol});
            return;
        }

        String status;
        if (targetDt != null) {
            status = placeTypedDataSafe(a, targetDt, ch.byteOrder, ch.name);
        } else {
            status = "label_only";
        }

        // Never attach labels/comments/bookmarks over disassembled code conflicts.
        if (!"skipped_code_conflict".equals(status)) {
            if (createLabelSafe(a, ch.name)) {
                nLabel++;
            }
            String preview = (ch.bitMask != null)
                    ? previewFlagValue(a, elemType, ch.byteOrder, cm, ch.bitMask)
                    : previewMemoryValues(a, elemType, ch.byteOrder, cm, elemCount, false, false);
            setCommentSafe(a, charComment(ch, elemType, direction, elemCount, groupStr, preview));
            nComment++;
            if (createBookmarks) {
                String bmCat = groupStr.isEmpty() ? "XDF2A2L" : ("XDF2A2L/" + groups.get(0));
                String bmTag = ch.bitMask != null
                        ? (ch.ctype + ", bitmask=" + maskCol)
                        : ch.ctype;
                addBookmarkSafe(a, bmCat, ch.name + " (" + bmTag + "): " + ch.longid);
            }
        }

        tsv.add(new String[]{"CHARACTERISTIC", Long.toHexString(ch.address), cleanTsv(ch.name),
                cleanTsv(ch.longid), cleanTsv(ch.ctype), String.valueOf(elemCount),
                cleanTsv(String.valueOf(elemType)), cleanTsv(ch.byteOrder),
                cleanTsv(cm != null ? cm.unit : ""),
                cleanTsv(cm != null ? cm.a + "/" + cm.b : ""),
                ch.lower != null ? String.valueOf(ch.lower) : "",
                ch.upper != null ? String.valueOf(ch.upper) : "",
                String.valueOf(expectedBytes), status, cleanTsv(groupStr), maskCol});
    }

    private void importAxisPts(AxisPts ap) throws Exception {
        Address a = toAddr(ap.address);
        RecordLayout rl = layouts.get(ap.deposit);
        String elemType = rl != null ? rl.axisDatatype : null;
        boolean indexDecr = rl != null && "INDEX_DECR".equals(rl.axisDirection);
        CompuMethod cm = compu.get(ap.conversion);

        DataType elemDt = resolveA2LType(elemType);
        DataType targetDt = (elemDt != null && ap.count >= 1)
                ? (ap.count > 1 ? new ArrayDataType(elemDt, ap.count, elemDt.getLength()) : elemDt)
                : null;
        int expectedBytes = targetDt != null ? targetDt.getLength() : 0;

        if (!rangeInMemory(a, Math.max(1, expectedBytes))) {
            nOobSkipped++;
            nWarn++;
            println("A2LIMPORT (axis bounds) WARN " + ap.name + " @" + a
                    + " (" + expectedBytes + "B): outside program memory");
            tsv.add(new String[]{"AXIS_PTS", Long.toHexString(ap.address), cleanTsv(ap.name),
                    cleanTsv(ap.longid), "axis", String.valueOf(ap.count),
                    cleanTsv(String.valueOf(elemType)), cleanTsv(ap.byteOrder),
                    cleanTsv(cm != null ? cm.unit : ""),
                    cleanTsv(cm != null ? cm.a + "/" + cm.b : ""),
                    ap.lower != null ? String.valueOf(ap.lower) : "",
                    ap.upper != null ? String.valueOf(ap.upper) : "",
                    String.valueOf(expectedBytes), "skipped_out_of_bounds", "", ""});
            return;
        }

        String status;
        if (targetDt != null) {
            status = placeTypedDataSafe(a, targetDt, ap.byteOrder, ap.name);
        } else {
            status = "label_only";
        }

        if (!"skipped_code_conflict".equals(status)) {
            if (createLabelSafe(a, ap.name)) {
                nLabel++;
            }
            String preview = previewMemoryValues(a, elemType, ap.byteOrder, cm, ap.count, true, indexDecr);
            setCommentSafe(a, axisComment(ap, elemType, indexDecr, cm, preview));
            nComment++;
            if (createBookmarks) {
                addBookmarkSafe(a, "XDF2A2L/Axes", ap.name + " (" + ap.count + " pts): " + ap.longid);
            }
        }

        tsv.add(new String[]{"AXIS_PTS", Long.toHexString(ap.address), cleanTsv(ap.name),
                cleanTsv(ap.longid), "axis", String.valueOf(ap.count),
                cleanTsv(String.valueOf(elemType)), cleanTsv(ap.byteOrder),
                cleanTsv(cm != null ? cm.unit : ""),
                cleanTsv(cm != null ? cm.a + "/" + cm.b : ""),
                ap.lower != null ? String.valueOf(ap.lower) : "",
                ap.upper != null ? String.valueOf(ap.upper) : "",
                String.valueOf(expectedBytes), status, "", ""});
    }

    private String charComment(
            Characteristic ch, String elemType, String direction, long elemCount,
            String groupStr, String preview) {
        StringBuilder sb = new StringBuilder();
        sb.append("A2L (converted from community XDF - NOT manufacturer-original): ")
          .append(ch.longid);
        sb.append(" [").append(ch.ctype).append(" ").append(elemCount).append(" elements");
        if ("MAP".equals(ch.ctype) && ch.axes.size() == 2) {
            int cols = Math.max(1, ch.axes.get(0).maxAxisPoints);
            int rows = Math.max(1, ch.axes.get(1).maxAxisPoints);
            sb.append(", ").append(rows).append("x").append(cols).append(" ").append(direction);
        } else if (!ch.axes.isEmpty()) {
            sb.append(", axes ");
            for (int i = 0; i < ch.axes.size(); i++) {
                if (i > 0) sb.append(",");
                sb.append(Math.max(1, ch.axes.get(i).maxAxisPoints));
            }
        }
        sb.append("]");
        if (!groupStr.isEmpty()) {
            sb.append(" group=").append(groupStr);
        }
        if (elemType != null) {
            sb.append(" type=").append(elemType);
        }
        sb.append(" byteorder=").append(ch.byteOrder);
        if (ch.bitMask != null) {
            String maskHex = "0x" + Long.toHexString(ch.bitMask).toUpperCase(Locale.US);
            sb.append(" bitmask=").append(maskHex);
            if (Long.bitCount(ch.bitMask) == 1) {
                sb.append(" (bit ").append(Long.numberOfTrailingZeros(ch.bitMask)).append(")");
            } else if (ch.bitMask != 0L) {
                int lo = Long.numberOfTrailingZeros(ch.bitMask);
                int hi = 63 - Long.numberOfLeadingZeros(ch.bitMask);
                sb.append(" (bits ").append(lo).append("..").append(hi).append(")");
            }
        }
        if (ch.discrete) {
            sb.append(" DISCRETE");
        }
        CompuMethod cm = compu.get(ch.conversion);
        if (cm != null) {
            if ("TAB_VERB".equals(cm.kind) && cm.compuTabRef != null) {
                CompuVtab vt = compuVtabs.get(cm.compuTabRef);
                sb.append(" conversion=TAB_VERB");
                if (vt != null && !vt.entries.isEmpty()) {
                    sb.append(" (");
                    int idx = 0;
                    for (Map.Entry<Long, String> e : vt.entries.entrySet()) {
                        if (idx++ > 0) sb.append(", ");
                        sb.append(e.getKey()).append("=").append(e.getValue());
                    }
                    sb.append(")");
                }
            } else {
                sb.append(" unit=").append(cm.unit.isEmpty() ? "(none)" : cm.unit)
                  .append(" phys=").append(cm.a).append("*raw+").append(cm.b)
                  .append(" (").append(cm.kind).append(")");
            }
        }
        if (ch.lower != null || ch.upper != null) {
            sb.append(" limits=").append(ch.lower).append("..").append(ch.upper);
        }
        if (!preview.isEmpty()) {
            sb.append(" | ").append(preview);
        }
        for (int i = 0; i < ch.axes.size(); i++) {
            AxisDescr ad = ch.axes.get(i);
            String axisTag = (ch.axes.size() == 2) ? (i == 0 ? "X-axis" : "Y-axis") : "Axis";
            if ("COM_AXIS".equals(ad.attribute) && ad.axisPtsRef != null) {
                AxisPts ap = axisPts.get(ad.axisPtsRef);
                if (ap != null) {
                    CompuMethod acm = compu.get(ap.conversion);
                    sb.append("\n  ").append(axisTag).append(": ").append(ap.name)
                      .append(" @ 0x").append(Long.toHexString(ap.address))
                      .append(" (").append(ap.count).append(" pts");
                    if (acm != null && !acm.unit.isEmpty()) {
                        sb.append(", ").append(acm.unit);
                    }
                    sb.append(")");
                }
            } else if ("FIX_AXIS".equals(ad.attribute)) {
                sb.append("\n  ").append(axisTag).append(": FIX_AXIS (0..").append(ad.maxAxisPoints - 1).append(")");
            }
        }
        sb.append("\n  deposit=").append(ch.deposit)
          .append(" conversion=").append(ch.conversion);
        return sb.toString();
    }

    private String axisComment(
            AxisPts ap, String elemType, boolean indexDecr, CompuMethod cm, String preview) {
        StringBuilder sb = new StringBuilder();
        sb.append("A2L AXIS_PTS (community XDF, NOT manufacturer-original): ").append(ap.longid);
        sb.append(" count=").append(ap.count);
        if (elemType != null) {
            sb.append(" type=").append(elemType);
        }
        if (indexDecr) {
            sb.append(" order=INDEX_DECR");
        }
        if (cm != null) {
            sb.append(" unit=").append(cm.unit.isEmpty() ? "(none)" : cm.unit)
              .append(" phys=").append(cm.a).append("*raw+").append(cm.b);
        }
        if (ap.lower != null || ap.upper != null) {
            sb.append(" limits=").append(ap.lower).append("..").append(ap.upper);
        }
        sb.append(" byteorder=").append(ap.byteOrder);
        if (!preview.isEmpty()) {
            sb.append(" | ").append(preview);
        }
        List<String> users = axisUsers.get(ap.name);
        if (users != null && !users.isEmpty()) {
            Set<String> uniqueUsers = new LinkedHashSet<>(users);
            sb.append("\n  Referenced by: ").append(String.join(", ", uniqueUsers));
        }
        return sb.toString();
    }

    // ---- safe Ghidra mutators (preserve existing research) ----
    private boolean createLabelSafe(Address a, String name) {
        try {
            SymbolTable st = currentProgram.getSymbolTable();
            Namespace ns = targetNamespace != null ? targetNamespace : currentProgram.getGlobalNamespace();
            for (Symbol s : st.getSymbols(a)) {
                if (name.equals(s.getName()) && ns.equals(s.getParentNamespace())) {
                    return true; // idempotent: already present
                }
            }
            if (targetNamespace != null) {
                st.createLabel(a, name, targetNamespace, SourceType.IMPORTED);
            } else {
                st.createLabel(a, name, SourceType.IMPORTED);
            }
            return true;
        } catch (Exception ex) {
            nWarn++;
            println("A2LIMPORT (label) WARN " + name + " @" + a + ": "
                    + ex.getClass().getSimpleName());
            return false;
        }
    }

    private void setCommentSafe(Address a, String text) {
        try {
            Listing listing = currentProgram.getListing();
            String existing = listing.getComment(CommentType.PLATE, a);
            if (existing != null && !existing.trim().isEmpty()) {
                if (existing.contains(text)) {
                    return; // idempotent: preserve existing comments verbatim
                }
                listing.setComment(a, CommentType.PLATE, existing + "\n" + text);
            } else {
                listing.setComment(a, CommentType.PLATE, text);
            }
        } catch (Exception ex) {
            // Never disassemble calibration data addresses to attach a comment.
            nWarn++;
            println("A2LIMPORT (comment) WARN @" + a + ": " + ex.getClass().getSimpleName());
        }
    }

    private void addBookmarkSafe(Address a, String category, String comment) {
        try {
            BookmarkManager bm = currentProgram.getBookmarkManager();
            for (Bookmark existing : bm.getBookmarks(a, BookmarkType.NOTE)) {
                if (category.equals(existing.getCategory()) && comment.equals(existing.getComment())) {
                    return; // idempotent
                }
            }
            bm.setBookmark(a, BookmarkType.NOTE, category, comment);
            nBookmark++;
        } catch (Exception ignored) {
        }
    }

    // ---- export ----
    private void writeTsv(String path) throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append("kind\taddress_hex\tname\tlongid\ttype\telements\telem_type\tbyte_order"
                + "\tunit\tcoeff_a_over_b\tlower\tupper\texpected_bytes\tstatus\tgroup\tbit_mask\n");
        for (String[] row : tsv) {
            sb.append(String.join("\t", row)).append('\n');
        }
        Files.write(Paths.get(path), sb.toString().getBytes(StandardCharsets.UTF_8));
        println("A2LIMPORT tsv=" + path + " rows=" + tsv.size());
    }
}