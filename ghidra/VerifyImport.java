// @category GKBitworks
// Read-back verification for ImportXdfA2L.
//
// Usage (postScript):
//   VerifyImport.java <import.tsv>
//
// For every row of the import TSV this script re-queries the *saved* Ghidra
// program and confirms:
//   * the manifest is non-empty (an empty manifest never false-passes),
//   * for imported / existing_compatible rows: a matching label symbol, a
//     DEFINED data item (Listing.getDefinedDataAt) whose byte length matches
//     expected_bytes, and a non-empty PLATE comment exist at the address,
//   * for flag rows (non-empty bit_mask column): a PLATE comment line for that
//     flag carries the exact bitmask=<hex> token (word/hex-boundary checked,
//     never substring-matched),
//   * for preserved_existing_data rows: the existing defined data was kept,
//     the label was added, and the PLATE comment is non-empty,
//   * skipped_code_conflict / skipped_out_of_bounds / data_failed rows are
//     counted explicitly so nothing is silently hidden.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.Symbol;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.List;
import java.util.regex.Pattern;

public class VerifyImport extends GhidraScript {

    private static boolean commentMatchesBitMask(String comment, String longId, String bitMask) {
        if (comment == null || comment.trim().isEmpty()) {
            return false;
        }
        Pattern maskPattern = Pattern.compile(
                "(?i)(?:^|[^0-9a-zA-Z_])bitmask=" + Pattern.quote(bitMask) + "(?![0-9a-fA-F])");
        String[] commentLines = comment.split("\\r?\\n");
        String expectedHeader = (longId != null && !longId.isEmpty()) ? (": " + longId + " [") : null;
        for (String line : commentLines) {
            if (!maskPattern.matcher(line).find()) {
                continue;
            }
            if (expectedHeader == null || line.replace('\t', ' ').contains(expectedHeader)) {
                return true;
            }
        }
        return false;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            throw new IllegalArgumentException("usage: VerifyImport.java <import.tsv>");
        }
        List<String> lines = Files.readAllLines(Paths.get(args[0]), StandardCharsets.UTF_8);

        int nChar = 0, charOk = 0, nAxis = 0, axisOk = 0, miss = 0;
        int nPreserved = 0, nSkipped = 0;

        for (int i = 1; i < lines.size(); i++) {          // skip header
            String line = lines.get(i);
            if (line.trim().isEmpty()) {
                continue;
            }
            String[] f = line.split("\t", -1);
            if (f.length < 3) {
                continue;
            }
            String kind = f[0];
            Address a = toAddr(Long.parseLong(f[1], 16));
            String name = f[2];
            String longId = (f.length >= 4) ? f[3] : "";
            int expectedBytes = (f.length >= 13 && !f[12].isEmpty())
                    ? Integer.parseInt(f[12]) : 0;
            String status = (f.length >= 14 && !f[13].isEmpty()) ? f[13] : "imported";
            String bitMask = (f.length >= 16) ? f[15].trim() : "";

            if ("skipped_code_conflict".equals(status) || "skipped_out_of_bounds".equals(status)) {
                nSkipped++;
                println("VERIFY SKIPPED (" + status + ") " + kind + " 0x" + f[1] + " " + name);
                continue;
            }

            boolean hasLabel = false;
            for (Symbol s : currentProgram.getSymbolTable().getSymbols(a)) {
                if (name.equals(s.getName())) {
                    hasLabel = true;
                    break;
                }
            }

            Data d = currentProgram.getListing().getDefinedDataAt(a);
            boolean hasData;
            if ("preserved_existing_data".equals(status)) {
                nPreserved++;
                Data containing = d != null ? d : currentProgram.getListing().getDefinedDataContaining(a);
                hasData = containing != null;
            } else if ("label_only".equals(status)) {
                hasData = true;
            } else if ("data_failed".equals(status)) {
                hasData = false;
            } else {
                // imported or existing_compatible: require exact expected_bytes match when > 0
                hasData = d != null && (expectedBytes <= 0 || d.getLength() == expectedBytes);
            }

            String c = currentProgram.getListing().getComment(CommentType.PLATE, a);
            boolean hasComment = c != null && !c.trim().isEmpty();
            if (hasComment && !bitMask.isEmpty()) {
                hasComment = commentMatchesBitMask(c, longId, bitMask);
            }

            boolean ok = hasLabel && hasData && hasComment;
            if ("CHARACTERISTIC".equals(kind)) {
                nChar++;
                if (ok) {
                    charOk++;
                }
            } else {
                nAxis++;
                if (ok) {
                    axisOk++;
                }
            }
            if (!ok) {
                miss++;
                int actualLen = d != null ? d.getLength() : -1;
                println("VERIFY MISS " + kind + " 0x" + f[1] + " " + name
                        + " status=" + status
                        + " label=" + hasLabel + " data=" + hasData
                        + " (len=" + actualLen + ", expected=" + expectedBytes + ")"
                        + " comment=" + hasComment);
            }
        }

        int totalChecked = nChar + nAxis;
        boolean pass = (totalChecked > 0) && (miss == 0);
        println("VERIFY sha256=" + currentProgram.getExecutableSHA256());
        println("VERIFY CHARACTERISTIC ok=" + charOk + "/" + nChar);
        println("VERIFY AXIS_PTS        ok=" + axisOk + "/" + nAxis);
        println("VERIFY preserved_existing=" + nPreserved + " skipped=" + nSkipped);
        println("VERIFY total rows=" + totalChecked + " missing=" + miss);
        println("VERIFY RESULT: " + (pass ? "PASS" : "FAIL"));
    }
}