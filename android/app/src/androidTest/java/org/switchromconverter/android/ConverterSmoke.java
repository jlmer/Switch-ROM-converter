package org.switchromconverter.android;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.os.Bundle;
import android.os.SystemClock;
import com.chaquo.python.PyObject;
import com.chaquo.python.PyException;
import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class ConverterSmoke extends Instrumentation {
    private static final String[] FIXTURES = {
            "synthetic.nsp", "synthetic.xci", "update.nsp", "dlc.nsp", "second-game.nsp", "unrelated-update.nsp", "prod.keys", "title.keys", "firmware.nca", "firmware.zip", "base.dnsp", "card.dxci", "update.dnsp", "dlc.dnsp",
    };

    @Override public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        start();
    }

    private static List<String> nativeOutput(String writer, String command, String path) throws Exception {
        Process process = new ProcessBuilder(writer, command, path).redirectErrorStream(true).start();
        List<String> lines = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
            for (String line; (line = reader.readLine()) != null;) lines.add(line);
        }
        if (process.waitFor() != 0) throw new AssertionError(lines);
        return lines;
    }

    private static List<PyObject> convert(File work, String writer, String name,
                                          boolean compressed, String... inputs) {
        return convertWithKey(work, writer, name, compressed, new File(work, "prod.keys").getPath(), inputs);
    }

    private static List<PyObject> convertWithKey(File work, String writer, String name, boolean compressed,
                                                 String prod, String... inputs) {
        String[] paths = Arrays.stream(inputs).map(input -> new File(work, input).getPath()).toArray(String[]::new);
        return Python.getInstance().getModule("android_converter").callAttr("convert_batch",
                paths, new File(work, name).getPath(), prod,
                prod == null ? null : new File(work, "title.keys").getPath(), compressed, writer, new Progress()).asList();
    }

    private static String benchmark(File work, String writer) throws Exception {
        long[] oldMs = new long[3];
        long[] newMs = new long[3];
        long size = 96L * 1024 * 1024;
        for (int run = 0; run < 3; run++) {
            for (int order = 0; order < 2; order++) {
                boolean reuse = (run + order) % 2 == 1;
                File input = new File(work, "benchmark-" + reuse + ".nsp");
                Files.copy(new File(work, "synthetic.nsp").toPath(), input.toPath());
                try (RandomAccessFile file = new RandomAccessFile(input, "rw")) { file.setLength(size); }
                long start = SystemClock.elapsedRealtime();
                List<PyObject> outputs = Python.getInstance().getModule("android_converter").callAttr("convert_batch",
                        new String[]{input.getPath()}, new File(work, "benchmark-output").getPath(),
                        new File(work, "prod.keys").getPath(), null, false, writer, new Progress(), reuse).asList();
                (reuse ? newMs : oldMs)[run] = SystemClock.elapsedRealtime() - start;
                File output = new File(outputs.get(0).asList().get(1).toString());
                if (output.length() != size || input.exists() == reuse) throw new AssertionError("Unexpected staging files");
                Files.delete(output.toPath());
                Files.deleteIfExists(input.toPath());
            }
        }
        Arrays.sort(oldMs);
        Arrays.sort(newMs);
        return "96 MiB Raw staging median: separate copy " + oldMs[1] + " ms; reuse " + newMs[1] + " ms.";
    }

    @Override public void onStart() {
        Bundle report = new Bundle();
        File work = null;
        try {
            Context target = getTargetContext();
            int icon = target.getApplicationInfo().icon;
            if (icon == 0 || !target.getResources().getResourceEntryName(icon).equals("ic_launcher")
                    || !(target.getDrawable(icon) instanceof android.graphics.drawable.AdaptiveIconDrawable)) {
                throw new AssertionError("The installed app must provide its own adaptive launcher icon.");
            }
            work = Files.createTempDirectory(target.getCacheDir().toPath(), "smoke-").toFile();
            for (String name : FIXTURES) {
                try (InputStream input = getContext().getAssets().open("fixtures/" + name)) {
                    Files.copy(input, new File(work, name).toPath());
                }
            }
            if (!Python.isStarted()) Python.start(new AndroidPlatform(target));
            String writer = new File(target.getApplicationInfo().nativeLibraryDir, "libnxconvert.so").getPath();
            for (String extension : new String[]{"nsp", "xci"}) {
                for (boolean compressed : new boolean[]{false, true}) {
                    String suffix = compressed ? ".nx" : extension.equals("nsp") ? ".dnsp" : ".dxci";
                    List<PyObject> outputs = convert(work, writer, extension + compressed, compressed, "synthetic." + extension);
                    List<PyObject> result = outputs.get(0).asList();
                    String output = result.get(1).toString();
                    File actual = new File(output);
                    if (outputs.size() != 1 || !actual.isFile() || !output.endsWith(suffix)) {
                        throw new AssertionError(output);
                    }
                    if (compressed) nativeOutput(writer, "verify", output);
                    else {
                        byte[] bytes = Files.readAllBytes(actual.toPath());
                        int offset = extension.equals("xci") ? 0x100 : 0;
                        String expected = extension.equals("xci") ? "DXCI" : "PFS0";
                        if (!new String(bytes, offset, 4, StandardCharsets.US_ASCII).equals(expected)) {
                            throw new AssertionError("Invalid Raw container");
                        }
                    }
                }
            }

            List<PyObject> outputs = convert(work, writer, "combined", true, "update.nsp", "synthetic.xci", "dlc.nsp");
            if (outputs.size() != 1) throw new AssertionError(outputs);
            List<PyObject> packed = outputs.get(0).asList();
            if (packed.get(0).toInt() != 1) throw new AssertionError("The XCI base must name the output");
            String archive = packed.get(1).toString();
            nativeOutput(writer, "verify", archive);
            List<String> roles = new ArrayList<>();
            for (String line : nativeOutput(writer, "contents", archive)) {
                if (line.startsWith("@SNAPSHOT\t")) roles.add(line.split("\t")[2]);
            }
            if (roles.size() != 3 || !roles.containsAll(Arrays.asList("base", "update", "dlc"))) {
                throw new AssertionError(roles);
            }
            if (convert(work, writer, "separate", false, "update.nsp", "synthetic.xci", "dlc.nsp").size() != 3) {
                throw new AssertionError("Raw conversion must return one output per input");
            }
            List<PyObject> multiGame = convert(work, writer, "library", true, "unrelated-update.nsp",
                    "dlc.nsp", "synthetic.xci", "second-game.nsp", "update.nsp");
            if (multiGame.size() != 2) throw new AssertionError(multiGame);
            for (PyObject item : multiGame) {
                List<PyObject> output = item.asList();
                int index = output.get(0).toInt();
                String file = output.get(1).toString();
                nativeOutput(writer, "verify", file);
                List<String> contents = nativeOutput(writer, "contents", file);
                List<String> snapshots = new ArrayList<>();
                for (String line : contents) if (line.startsWith("@SNAPSHOT\t")) snapshots.add(line);
                boolean first = index == 2;
                if ((!first && index != 3) || snapshots.size() != (first ? 3 : 2)
                        || snapshots.stream().anyMatch(line -> !line.split("\t")[3].equals(
                                first ? "0100000000010000" : "0100000000020000"))) {
                    throw new AssertionError(contents);
                }
            }

            List<PyObject> orphan = convert(work, writer, "unrelated", true, "synthetic.nsp", "unrelated-update.nsp");
            if (orphan.size() != 1 || orphan.get(0).asList().get(0).toInt() != 0) {
                throw new AssertionError("The unmatched update must not block the valid base game.");
            }

            for (String base : new String[]{"base.dnsp", "card.dxci"}) {
                List<PyObject> clear = convertWithKey(work, writer, base + "-keyless", false,
                        null, base, "update.dnsp", "dlc.dnsp");
                if (clear.size() != 1) throw new AssertionError(clear);
                String file = clear.get(0).asList().get(1).toString();
                if (!file.endsWith(".nx")) throw new AssertionError(file);
                nativeOutput(writer, "verify", file);
                long snapshots = nativeOutput(writer, "contents", file).stream()
                        .filter(line -> line.startsWith("@SNAPSHOT\t")).count();
                if (snapshots != 3 || !new File(work, base).isFile()) throw new AssertionError(file);
            }
            try {
                convertWithKey(work, writer, "missing-key", false, null, "base.dnsp", "update.nsp");
                throw new AssertionError("Encrypted input was accepted without keys");
            } catch (PyException expected) {
                if (!expected.getMessage().contains("Choose prod.keys")) throw expected;
            }
            List<PyObject> mixed = convert(work, writer, "mixed-key", false, "base.dnsp", "update.nsp");
            if (mixed.size() != 1 || !mixed.get(0).asList().get(1).toString().endsWith(".nx")) {
                throw new AssertionError(mixed);
            }

            File firmwareFolder = new File(work, "firmware-folder");
            Files.createDirectory(firmwareFolder.toPath());
            Files.copy(new File(work, "firmware.nca").toPath(), new File(firmwareFolder, "firmware.nca").toPath());
            List<PyObject> firmwareOutputs = convert(work, writer, "firmware", true, "firmware-folder", "firmware.zip");
            if (firmwareOutputs.size() != 2) throw new AssertionError(firmwareOutputs);
            for (PyObject item : firmwareOutputs) {
                File folder = new File(item.asList().get(1).toString());
                byte[] bytes = Files.readAllBytes(new File(folder, "firmware.dnca").toPath());
                if (!new String(bytes, 0x200, 4, StandardCharsets.US_ASCII).equals("DNCA")) {
                    throw new AssertionError("Invalid firmware output");
                }
            }

            String measured = benchmark(work, writer);
            File stagedBase = new File(work, "private-base.nsp");
            File stagedUpdate = new File(work, "private-update.nsp");
            Files.copy(new File(work, "synthetic.nsp").toPath(), stagedBase.toPath());
            Files.copy(new File(work, "update.nsp").toPath(), stagedUpdate.toPath());
            List<PyObject> packedInPlace = Python.getInstance().getModule("android_converter").callAttr("convert_batch",
                    new String[]{stagedBase.getPath(), stagedUpdate.getPath()}, new File(work, "private-nx").getPath(),
                    new File(work, "prod.keys").getPath(), null, true, writer, new Progress(), true).asList();
            List<PyObject> packedRun = packedInPlace.get(0).asList();
            if (packedInPlace.size() != 1 || packedRun.get(2).asList().size() != 2
                    || stagedBase.exists() || stagedUpdate.exists()) throw new AssertionError("Private staging was not reused");
            nativeOutput(writer, "verify", packedRun.get(1).toString());

            report.putString("stream", "\nPASS: single-file conversion, multi-game NX grouping, batch Raw, unmatched update isolation, firmware, keyless conversion, mixed keys, and the launcher icon.\n" + measured + "\n");
            finish(Activity.RESULT_OK, report);
        } catch (Throwable error) {
            report.putString("stream", android.util.Log.getStackTraceString(error));
            finish(Activity.RESULT_CANCELED, report);
        } finally {
            if (work != null) {
                try (java.util.stream.Stream<java.nio.file.Path> paths = Files.walk(work.toPath())) {
                    paths.sorted(java.util.Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
                } catch (Exception ignored) { }
            }
        }
    }

    public static final class Progress {
        public boolean isCancelled() { return false; }
        public boolean waitForCancellation(long millis) throws InterruptedException {
            Thread.sleep(millis);
            return false;
        }
        public void report(String label, double percent) { }
        public void showGroup(int baseIndex, String rows) { }
        public void warn(int index, String message) { }
    }
}
