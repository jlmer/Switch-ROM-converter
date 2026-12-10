package org.switchromconverter.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.graphics.drawable.StateListDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.SystemClock;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;

import com.chaquo.python.PyObject;
import com.chaquo.python.Python;
import com.chaquo.python.android.AndroidPlatform;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HashMap;
import java.util.Map;
import java.util.Collections;
import java.util.Set;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

public class MainActivity extends Activity {
    private static final int PICK_GAME = 1, PICK_PROD = 2, PICK_TITLE = 3, PICK_FOLDER = 7, GRANT_SOURCE_FOLDER = 8;
    private static final int BACKGROUND = 0xff0f1724, PANEL = 0xff172335, TEXT = 0xfff2f6ff;
    private static final int MUTED = 0xffaec0d6, ACCENT = 0xff61e3d2, DARK = 0xff092c30;
    private static final int BORDER = 0xff304258, CONTROL = 0xff22334a, SELECTED = 0xff194a4b;

    private Uri prod, title;
    private final List<Input> games = new ArrayList<>();
    private final List<Output> results = new ArrayList<>();
    private final Map<Uri, byte[]> sourceHashes = new HashMap<>();
    private final Map<String, Input> accessibleFiles = new HashMap<>();
    private File work;
    private boolean busy;
    private Operation operation;
    private Button addButton, clearQueue, clearResult, prodButton, titleButton, action, cancel;
    private RadioButton raw, nx;
    private CheckBox replaceOriginals;
    private boolean removeAfterSave;
    private ProgressBar meter;
    private TextView status, percent, keyHint, formatHint;
    private boolean preferredNx;
    private LinearLayout baseFiles, groupedFiles;
    private boolean openedPicker;
    private boolean finishedConversion;

    private static final class Input {
        final Uri uri;
        final String name;
        final Uri parent;
        final List<Input> members;
        Input(Uri uri, String name, Uri parent) { this(uri, name, parent, Collections.emptyList()); }
        Input(Uri uri, String name, Uri parent, List<Input> members) {
            this.uri = uri; this.name = name; this.parent = parent; this.members = members;
        }
        String stem() { return members.isEmpty() ? name.substring(0, name.lastIndexOf('.')) : name; }
        String suffix() { return name.substring(name.lastIndexOf('.')).toLowerCase(Locale.ROOT); }
        boolean decryptedGame() { return members.isEmpty() && isDecryptedGame(name); }
        boolean gameFile() { return members.isEmpty() && !suffix().equals(".zip"); }
        String id() { return uri.getAuthority() + ":" + DocumentsContract.getDocumentId(uri); }
    }

    private static final class Output {
        final File file;
        final String name;
        final String folder;
        final List<Uri> originals;
        final Uri parent;
        Output(File file, String name, String folder, List<Uri> originals, Uri parent) {
            this.file = file; this.name = name; this.folder = folder; this.originals = originals; this.parent = parent;
        }
    }

    @Override public void onCreate(Bundle bundle) {
        super.onCreate(bundle);
        getWindow().setStatusBarColor(BACKGROUND);
        getWindow().setNavigationBarColor(BACKGROUND);
        buildScreen();
        refreshControls();
    }

    private int dp(float value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private TextView text(String value, int size, int color, boolean bold) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        if (bold) view.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        return view;
    }

    private GradientDrawable background(int color, int radius) {
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(color);
        shape.setCornerRadius(dp(radius));
        return shape;
    }

    private GradientDrawable outlined(int color, int radius, int stroke) {
        GradientDrawable shape = background(color, radius);
        shape.setStroke(dp(1), stroke);
        return shape;
    }

    private RippleDrawable buttonBackground(int color, int radius) {
        return new RippleDrawable(ColorStateList.valueOf(0x24ffffff), background(color, radius), null);
    }

    private void divider(LinearLayout parent) {
        View line = new View(this);
        line.setBackgroundColor(BORDER);
        parent.addView(line, new LinearLayout.LayoutParams(-1, dp(1)));
    }

    private void formatChoice(RadioGroup group, RadioButton choice, String label, boolean last) {
        choice.setId(View.generateViewId());
        choice.setText(label);
        choice.setTextSize(14);
        choice.setGravity(Gravity.CENTER);
        choice.setTextColor(TEXT);
        choice.setButtonDrawable((android.graphics.drawable.Drawable) null);
        choice.setMinHeight(dp(48));
        choice.setPadding(dp(6), dp(4), dp(6), dp(4));
        StateListDrawable states = new StateListDrawable();
        states.addState(new int[]{android.R.attr.state_checked}, outlined(SELECTED, 10, ACCENT));
        states.addState(new int[]{}, outlined(CONTROL, 10, BORDER));
        choice.setBackground(new RippleDrawable(ColorStateList.valueOf(0x24ffffff), states, null));
        RadioGroup.LayoutParams params = new RadioGroup.LayoutParams(0, -2, 1);
        if (last) params.setMarginStart(dp(8));
        group.addView(choice, params);
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }

    private void space(LinearLayout parent, int height) {
        parent.addView(new View(this), new LinearLayout.LayoutParams(1, dp(height)));
    }

    private LinearLayout card(LinearLayout parent, String heading) {
        LinearLayout block = column();
        block.setBackground(outlined(PANEL, 18, BORDER));
        block.setPadding(dp(16), dp(14), dp(16), dp(16));
        if (!heading.isEmpty()) {
            block.addView(text(heading, 17, TEXT, true));
            space(block, 8);
        }
        parent.addView(block, new LinearLayout.LayoutParams(-1, -2));
        space(parent, 12);
        return block;
    }

    private Button button(LinearLayout parent, String label, int tint, int ink, Runnable callback) {
        Button view = new Button(this);
        view.setText(label);
        view.setTextSize(15);
        view.setTextColor(ink);
        view.setAllCaps(false);
        view.setMinHeight(dp(48));
        view.setBackground(buttonBackground(tint, 11));
        view.setPadding(dp(10), 0, dp(10), 0);
        view.setOnClickListener(v -> callback.run());
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(6);
        parent.addView(view, params);
        return view;
    }

    private void buildScreen() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(BACKGROUND);
        LinearLayout page = column();
        page.setPadding(dp(20), dp(20), dp(20), dp(24));
        scroll.addView(page);
        setContentView(scroll);

        LinearLayout header = new LinearLayout(this);
        header.setGravity(Gravity.CENTER_VERTICAL);
        ImageView logo = new ImageView(this);
        logo.setImageResource(org.switchromconverter.android.R.drawable.app_logo);
        header.addView(logo, new LinearLayout.LayoutParams(dp(54), dp(54)));
        LinearLayout brand = column();
        brand.setPadding(dp(12), 0, 0, 0);
        brand.addView(text("Switch ROM Converter", 23, TEXT, true));
        brand.addView(text("Games and firmware", 13, MUTED, false));
        header.addView(brand, new LinearLayout.LayoutParams(0, -2, 1));
        page.addView(header);
        space(page, 18);

        LinearLayout panes = column();
        LinearLayout filePane = column();
        LinearLayout conversionPane = column();
        panes.addView(filePane);
        panes.addView(conversionPane);
        page.addView(panes);
        scroll.addOnLayoutChangeListener((view, left, top, right, bottom, oldLeft, oldTop, oldRight, oldBottom) -> {
            int width = right - left;
            int height = bottom - top;
            if (width > 0 && height > 0 && (width != oldRight - oldLeft || height != oldBottom - oldTop)) {
                resizeLayout(page, panes, filePane, conversionPane, width, height);
            }
        });

        LinearLayout files = card(filePane, "");
        LinearLayout queueHeader = new LinearLayout(this);
        queueHeader.setGravity(Gravity.CENTER_VERTICAL);
        queueHeader.setMinimumHeight(dp(48));
        queueHeader.addView(text("Files and folders", 17, TEXT, true), new LinearLayout.LayoutParams(0, -2, 1));
        files.addView(queueHeader);
        clearQueue = button(queueHeader, "Clear", CONTROL, MUTED, this::clearConversion);
        clearQueue.setTextSize(13);
        clearQueue.setMinimumWidth(dp(60));
        clearQueue.setMinHeight(dp(48));
        clearQueue.setBackground(new android.graphics.drawable.InsetDrawable(
                buttonBackground(CONTROL, 9), 0, dp(6), 0, dp(6)));
        clearQueue.setLayoutParams(new LinearLayout.LayoutParams(-2, dp(48)));
        clearQueue.setVisibility(View.GONE);
        baseFiles = column();
        files.addView(baseFiles);
        addButton = button(files, "Add", CONTROL, TEXT, () -> new AlertDialog.Builder(this)
                .setTitle("Add to queue")
                .setItems(new String[]{"Files", "Folder"}, (dialog, choice) -> pick(choice == 0 ? PICK_GAME : PICK_FOLDER))
                .show());
        space(files, 8);
        files.addView(text("NSP, XCI, DNSP, DXCI, firmware ZIP or folder", 13, MUTED, false));
        LinearLayout keys = card(filePane, "Decryption keys");
        keyHint = text("", 13, MUTED, false);
        keys.addView(keyHint);
        prodButton = button(keys, "Choose prod.keys", 0xff293a54, TEXT, () -> pick(PICK_PROD));
        titleButton = button(keys, "Choose title.keys (optional)", 0xff293a54, TEXT, () -> pick(PICK_TITLE));

        LinearLayout formats = card(conversionPane, "");
        TextView formatTitle = text("Output format", 17, TEXT, true);
        formatTitle.setGravity(Gravity.CENTER_VERTICAL);
        formatTitle.setMinHeight(dp(48));
        formats.addView(formatTitle);
        RadioGroup choices = new RadioGroup(this);
        choices.setOrientation(RadioGroup.HORIZONTAL);
        raw = new RadioButton(this);
        formatChoice(choices, raw, "Raw", false);
        nx = new RadioButton(this);
        formatChoice(choices, nx, "Compressed (NX)", true);
        choices.check(raw.getId());
        raw.setOnClickListener(v -> preferredNx = false);
        nx.setOnClickListener(v -> preferredNx = true);
        formats.addView(choices);
        formatHint = text("", 13, MUTED, false);
        space(formats, 8);
        formats.addView(formatHint);
        space(formats, 8);
        divider(formats);
        space(formats, 4);
        replaceOriginals = new CheckBox(this);
        replaceOriginals.setText("Replace original game files");
        replaceOriginals.setTextColor(TEXT);
        replaceOriginals.setButtonTintList(ColorStateList.valueOf(ACCENT));
        formats.addView(replaceOriginals);
        formats.addView(text("Outputs are saved beside the source files.", 13, MUTED, false));
        space(formats, 10);
        action = button(formats, "Convert files", ACCENT, DARK, this::onPrimaryAction);
        action.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        cancel = button(formats, "Cancel", CONTROL, TEXT, () -> operation.stop());
        cancel.setVisibility(View.GONE);
        LinearLayout progress = card(conversionPane, "");
        status = text("Add files or a folder to start.", 14, MUTED, false);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        progress.addView(status);
        meter = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        meter.setMax(100);
        meter.setProgressTintList(ColorStateList.valueOf(ACCENT));
        meter.setProgressBackgroundTintList(ColorStateList.valueOf(0xff314056));
        progress.addView(meter, new LinearLayout.LayoutParams(-1, dp(18)));
        meter.setVisibility(View.GONE);
        percent = text("", 13, MUTED, false);
        percent.setGravity(Gravity.END);
        progress.addView(percent);
        percent.setVisibility(View.GONE);
        groupedFiles = column();
        conversionPane.addView(groupedFiles);
        clearResult = button(conversionPane, "Clear", 0xff293a54, TEXT, this::clearConversion);
        clearResult.setVisibility(View.GONE);
    }

    private void resizeLayout(LinearLayout page, LinearLayout panes, LinearLayout filePane,
                              LinearLayout conversionPane, int width, int height) {
        boolean tablet = getResources().getConfiguration().smallestScreenWidthDp >= 600;
        boolean wide = tablet && width > height && width >= dp(740);
        int maxContent = wide ? 1060 : 620;
        int inset = dp(wide ? 26 : 16) + Math.max(0, width - dp(maxContent)) / 2;
        page.setPadding(inset, dp(wide ? 28 : 18), inset, dp(24));
        panes.setOrientation(wide ? LinearLayout.HORIZONTAL : LinearLayout.VERTICAL);
        LinearLayout.LayoutParams left = new LinearLayout.LayoutParams(wide ? 0 : -1, -2, wide ? 1f : 0f);
        LinearLayout.LayoutParams right = new LinearLayout.LayoutParams(wide ? 0 : -1, -2, wide ? 1f : 0f);
        if (wide) right.setMarginStart(dp(20));
        filePane.setLayoutParams(left);
        conversionPane.setLayoutParams(right);
    }

    private void pick(int kind) {
        boolean sources = kind == PICK_FOLDER || kind == GRANT_SOURCE_FOLDER;
        Intent picker = new Intent(sources ? Intent.ACTION_OPEN_DOCUMENT_TREE : Intent.ACTION_OPEN_DOCUMENT);
        if (!sources) {
            picker.addCategory(Intent.CATEGORY_OPENABLE);
            picker.setType("*/*");
            if (kind == PICK_GAME) picker.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        } else {
            picker.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        }
        Uri initial = Uri.parse("content://com.android.externalstorage.documents/document/primary%3ADownload");
        if (kind == GRANT_SOURCE_FOLDER) {
            for (Input input : games) {
                if (input.parent != null) continue;
                if ("com.android.externalstorage.documents".equals(input.uri.getAuthority())) {
                    String id = DocumentsContract.getDocumentId(input.uri);
                    int separator = id.lastIndexOf('/');
                    if (separator > 0) initial = DocumentsContract.buildDocumentUri(input.uri.getAuthority(), id.substring(0, separator));
                }
                break;
            }
        }
        if (!openedPicker || kind == GRANT_SOURCE_FOLDER) {
            picker.putExtra(DocumentsContract.EXTRA_INITIAL_URI, initial);
            openedPicker = true;
        }
        startActivityForResult(picker, kind);
    }

    private void fileRow(LinearLayout list, Input file, Runnable remove) {
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setBackground(background(0xff223149, 10));
        row.setPadding(dp(10), 0, dp(4), 0);
        TextView name = text(file.name, 14, TEXT, false);
        name.setMaxLines(2);
        name.setEllipsize(android.text.TextUtils.TruncateAt.END);
        row.addView(name, new LinearLayout.LayoutParams(0, -2, 1));
        Button button = new Button(this, null, android.R.attr.borderlessButtonStyle);
        button.setText("×");
        button.setTextColor(TEXT);
        button.setTextSize(20);
        button.setContentDescription("Remove " + file.name);
        button.setEnabled(!busy);
        button.setOnClickListener(v -> {
            remove.run();
            selectionChanged();
        });
        row.addView(button, new LinearLayout.LayoutParams(dp(48), dp(48)));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(6);
        list.addView(row, params);
    }

    private void clearConversion() {
        if (busy) return;
        games.clear();
        selectionChanged();
    }

    private void selectionChanged() {
        finishedConversion = false;
        discardOutput();
        groupedFiles.removeAllViews();
        setProgress(selectionMessage(), 0);
        refreshControls();
    }

    private static boolean isDecryptedGame(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.endsWith(".dnsp") || lower.endsWith(".dxci");
    }

    private boolean needsKeys() {
        return games.stream().anyMatch(input -> !input.decryptedGame());
    }

    private String selectionMessage() {
        if (games.isEmpty()) return "Add files or a folder to start.";
        return needsKeys() && prod == null ? "Choose prod.keys to convert the encrypted inputs." : "Ready to convert.";
    }

    private void refreshControls() {
        addButton.setEnabled(!busy);
        clearQueue.setVisibility(games.isEmpty() ? View.GONE : View.VISIBLE);
        clearQueue.setEnabled(!busy);
        clearQueue.setAlpha(busy ? .45f : 1f);
        clearResult.setVisibility(!busy && finishedConversion ? View.VISIBLE : View.GONE);
        prodButton.setEnabled(!busy);
        titleButton.setEnabled(!busy);
        boolean forceNx = games.stream().anyMatch(Input::decryptedGame);
        boolean keyRequired = needsKeys();
        replaceOriginals.setEnabled(!busy && results.isEmpty() && games.stream().anyMatch(Input::gameFile));
        nx.setChecked(forceNx || preferredNx);
        if (!forceNx && !preferredNx) raw.setChecked(true);
        raw.setEnabled(!busy && results.isEmpty() && !forceNx);
        nx.setEnabled(!busy && results.isEmpty() && !forceNx);
        formatHint.setText(forceNx ? "DNSP and DXCI use Compressed (NX)." : "Raw: .dnsp or .dxci   ·   Compressed: .nx");
        keyHint.setVisibility(games.isEmpty() ? View.GONE : View.VISIBLE);
        keyHint.setText(keyRequired
                ? (prod == null ? "prod.keys is required for encrypted inputs." : "Using the selected keys for encrypted inputs.")
                : "This batch can be converted without keys.");
        baseFiles.removeAllViews();
        for (Input file : games) fileRow(baseFiles, file, () -> games.remove(file));
        action.setEnabled(!busy && (!results.isEmpty() || (!games.isEmpty() && (!keyRequired || prod != null))));
        action.setAlpha(action.isEnabled() ? 1f : .45f);
        action.setText(results.isEmpty() ? "Convert files" : "Retry");
        cancel.setVisibility(busy ? View.VISIBLE : View.GONE);
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null) return;
        Uri uri = data.getData();
        if (requestCode == PICK_GAME) {
            List<Input> picked = new ArrayList<>();
            ClipData clip = data.getClipData();
            if (clip == null && uri != null) picked.add(new Input(uri, fileName(uri), null));
            if (clip != null) {
                for (int i = 0; i < clip.getItemCount(); i++) {
                    Uri item = clip.getItemAt(i).getUri();
                    if (item != null) picked.add(new Input(item, fileName(item), null));
                }
            }
            for (Input item : picked) {
                if (!DocumentsContract.isDocumentUri(this, item.uri) || !isSupportedFile(item.name)) {
                    status.setText("Choose NSP, XCI, DNSP, DXCI or firmware ZIP files.");
                    return;
                }
            }
            if (!picked.isEmpty()) addImported(picked);
            return;
        }
        if (uri == null) return;
        if (requestCode == PICK_FOLDER || requestCode == GRANT_SOURCE_FOLDER) {
            if ((data.getFlags() & Intent.FLAG_GRANT_WRITE_URI_PERMISSION) == 0) {
                status.setText("Choose a folder Android allows this app to write to.");
                return;
            }
            importFolder(uri, requestCode == GRANT_SOURCE_FOLDER);
            return;
        }
        if (requestCode == PICK_PROD) {
            prod = uri;
            prodButton.setText(fileName(uri));
        } else if (requestCode == PICK_TITLE) {
            title = uri;
            titleButton.setText(fileName(uri));
        }
        selectionChanged();
    }

    private static boolean isSupportedFile(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.endsWith(".nsp") || lower.endsWith(".xci") || lower.endsWith(".zip") || isDecryptedGame(lower);
    }

    private void addSelection(List<Input> picked) {
        Map<String, Integer> queued = new HashMap<>();
        for (int i = 0; i < games.size(); i++) queued.put(games.get(i).id(), i);
        for (Input item : picked) {
            Input accessible = item.parent == null ? accessibleFiles.getOrDefault(item.id(), item) : item;
            Integer existing = queued.putIfAbsent(item.id(), games.size());
            if (existing == null) games.add(accessible);
            else if (games.get(existing).parent == null && accessible.parent != null) games.set(existing, accessible);
        }
    }

    private void importFolder(Uri tree, boolean grantOnly) {
        Operation job = begin("Scanning folder", 0);
        new Thread(() -> {
            List<Input> found = new ArrayList<>();
            Set<String> seen = new HashSet<>();
            ArrayDeque<String> pending = new ArrayDeque<>();
            pending.add(DocumentsContract.getTreeDocumentId(tree));
            try {
                while (!pending.isEmpty()) {
                    job.check();
                    String folder = pending.removeFirst();
                    if (!seen.add(folder)) continue;
                    Uri folderUri = DocumentsContract.buildDocumentUriUsingTree(tree, folder);
                    List<Input> firmware = new ArrayList<>();
                    boolean hasGames = false;
                    Uri children = DocumentsContract.buildChildDocumentsUriUsingTree(tree, folder);
                    String[] columns = {DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                            DocumentsContract.Document.COLUMN_DISPLAY_NAME, DocumentsContract.Document.COLUMN_MIME_TYPE};
                    try (Cursor cursor = getContentResolver().query(children, columns, null, null, null)) {
                        if (cursor == null) throw new IOException("Unable to read the selected folder.");
                        while (cursor.moveToNext()) {
                            job.check();
                            String id = cursor.getString(0);
                            String name = cursor.getString(1);
                            if (DocumentsContract.Document.MIME_TYPE_DIR.equals(cursor.getString(2))) {
                                if (name == null || !name.endsWith(".decrypted")) pending.add(id);
                            } else if (name != null) {
                                String lower = name.toLowerCase(Locale.ROOT);
                                Uri child = DocumentsContract.buildDocumentUriUsingTree(tree, id);
                                if (isSupportedFile(name)) {
                                    found.add(new Input(child, name, folderUri));
                                    hasGames |= !lower.endsWith(".zip");
                                } else if ((lower.endsWith(".nca") || lower.endsWith(".dnca")) && !name.startsWith("._")) {
                                    firmware.add(new Input(child, name, folderUri));
                                }
                            }
                        }
                    }
                    if (!grantOnly && !firmware.isEmpty()) {
                        if (hasGames) throw new IOException("Keep loose firmware NCA files in a separate folder.");
                        found.add(new Input(folderUri, fileName(folderUri), folderUri, firmware));
                    }
                }
                found.sort((first, second) -> first.name.compareToIgnoreCase(second.name));
                runOnUiThread(() -> {
                    if (job.isCancelled()) end("Folder import cancelled.", 0);
                    else {
                        for (Input item : found) accessibleFiles.put(item.id(), item);
                        if (grantOnly) grantSelectedFiles();
                        else if (found.isEmpty()) end("No games or firmware found in this folder.", 0);
                        else addImported(found);
                    }
                });
            } catch (Exception error) {
                postFailure(job, error, "Could not read the folder");
            }
        }, "folder-import").start();
    }

    private void grantSelectedFiles() {
        int granted = 0;
        for (int i = 0; i < games.size(); i++) {
            Input input = games.get(i);
            if (input.parent != null) continue;
            Input accessible = accessibleFiles.get(input.id());
            if (accessible != null) {
                games.set(i, accessible);
                granted++;
            }
        }
        if (granted == 0) {
            end("The folder does not match the selected files. In the file picker, try Internal storage rather than the Downloads shortcut.", 0);
        } else {
            end(selectionMessage(), 0);
            onPrimaryAction();
        }
    }

    private void addImported(List<Input> found) {
        int before = games.size();
        addSelection(found);
        finishedConversion = false;
        discardOutput();
        groupedFiles.removeAllViews();
        end("Added " + (games.size() - before) + " items. " + selectionMessage(), 0);
    }

    private String fileName(Uri uri) {
        try (Cursor cursor = getContentResolver().query(
                uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst() && !cursor.isNull(0)) return cursor.getString(0);
        }
        return "Selected file";
    }

    private long fileSize(Uri uri) {
        try (Cursor cursor = getContentResolver().query(
                uri, new String[]{OpenableColumns.SIZE}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst() && !cursor.isNull(0)) return cursor.getLong(0);
        }
        return 0;
    }

    private void onPrimaryAction() {
        if (!results.isEmpty()) {
            save();
        } else if (games.stream().anyMatch(input -> input.parent == null)) {
            Input pending = games.stream().filter(input -> input.parent == null).findFirst().get();
            new AlertDialog.Builder(this)
                    .setTitle("Allow saving beside the source")
                    .setMessage("Choose the folder containing " + pending.name + " so Android lets the app save there.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Choose folder", (dialog, choice) -> pick(GRANT_SOURCE_FOLDER))
                    .show();
        } else if (replaceOriginals.isChecked() && games.stream().anyMatch(Input::gameFile)) {
            new AlertDialog.Builder(this)
                    .setTitle("Replace original game files?")
                    .setMessage("After the new files are saved beside the sources and checked, their original game files will be deleted.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Convert and replace", (dialog, choice) -> startConversion(true))
                    .show();
        } else startConversion(false);
    }

    private void startConversion(boolean trackSources) {
        final boolean keyRequired = needsKeys();
        if (games.isEmpty() || (keyRequired && prod == null) || busy) return;
        final boolean compressed = nx.isChecked();
        removeAfterSave = trackSources;
        finishedConversion = false;
        final List<Input> batch = new ArrayList<>(games);
        groupedFiles.removeAllViews();
        Operation job = begin("Opening game files and keys", 0);
        job.batch = batch;
        new Thread(() -> {
            File directory = null;
            try {
                directory = Files.createTempDirectory(getCacheDir().toPath(), "conversion-").toFile();
                File prodFile = null;
                File titleFile = null;
                if (keyRequired) {
                    prodFile = new File(directory, "prod.keys");
                    stage(prod, prodFile, job, "Loading keys", 0, 0);
                    if (title != null) {
                        titleFile = new File(directory, "title.keys");
                        stage(title, titleFile, job, "Loading keys", 0, 0);
                    }
                }
                List<File> staged = new ArrayList<>();
                Map<Uri, byte[]> tracked = new HashMap<>();
                String[] paths = new String[batch.size()];
                for (int index = 0; index < batch.size(); index++) {
                    Input input = batch.get(index);
                    File file = new File(directory, "input-" + index
                            + (input.members.isEmpty() ? input.suffix() : ""));
                    int start = 29 * index / batch.size();
                    int end = 29 * (index + 1) / batch.size();
                    String label = "Copying item " + (index + 1) + " of " + batch.size();
                    if (input.members.isEmpty()) {
                        MessageDigest digest = trackSources && input.gameFile() ? MessageDigest.getInstance("SHA-256") : null;
                        stage(input.uri, file, job, label, start, end - start, digest);
                        if (digest != null) tracked.put(input.uri, digest.digest());
                    } else {
                        Files.createDirectory(file.toPath());
                        for (Input member : input.members) {
                            if (member.name.contains("/") || member.name.contains("\\")) {
                                throw new IOException("Invalid firmware file name.");
                            }
                            File stagedMember = new File(file, member.name);
                            if (stagedMember.exists()) throw new IOException("Duplicate firmware file name.");
                            stage(member.uri, stagedMember, job, label, start, 0);
                        }
                    }
                    staged.add(file);
                    paths[index] = file.getPath();
                }
                job.report("Decrypting files", 30);
                if (!Python.isStarted()) Python.start(new AndroidPlatform(this));
                String writer = new File(getApplicationInfo().nativeLibraryDir, "libnxconvert.so").getPath();
                List<PyObject> converted = Python.getInstance().getModule("android_converter").callAttr("convert_batch",
                        paths, new File(directory, "output").getPath(), prodFile == null ? null : prodFile.getPath(),
                        titleFile == null ? null : titleFile.getPath(), compressed, writer, job, true).asList();
                List<Output> completedOutputs = new ArrayList<>();
                for (PyObject item : converted) {
                    List<PyObject> pair = item.asList();
                    String output = pair.get(1).toString();
                    Input input = batch.get(pair.get(0).toInt());
                    File file = new File(output);
                    if (file.isDirectory()) {
                        File[] members = file.listFiles();
                        if (members == null) throw new IOException("Unable to read firmware output.");
                        String folder = input.stem() + ".decrypted";
                        for (File member : members) completedOutputs.add(new Output(member, member.getName(), folder, Collections.emptyList(), input.parent));
                    } else {
                        String name = input.stem() + output.substring(output.lastIndexOf('.'));
                        List<Uri> originals = new ArrayList<>();
                        for (PyObject index : pair.get(2).asList()) originals.add(batch.get(index.toInt()).uri);
                        completedOutputs.add(new Output(file, name, null, originals, input.parent));
                    }
                }
                job.check();
                for (File file : staged) deleteTree(file);
                if (prodFile != null) prodFile.delete();
                if (titleFile != null) titleFile.delete();
                final File completed = directory;
                runOnUiThread(() -> {
                    if (isFinishing() || job.isCancelled()) {
                        deleteTree(completed);
                        end("Conversion cancelled.", 0);
                        return;
                    }
                    if (completedOutputs.isEmpty()) {
                        deleteTree(completed);
                        finishedConversion = true;
                        end("No output created. Review the files listed below.", 0);
                        return;
                    }
                    work = completed;
                    sourceHashes.putAll(tracked);
                    results.addAll(completedOutputs);
                    busy = false;
                    save();
                });
            } catch (Exception error) {
                deleteTree(directory);
                postFailure(job, error, "Conversion failed");
            }
        }, "game-conversion").start();
    }

    private void save() {
        if (results.isEmpty() || busy) return;
        final List<Output> batch = new ArrayList<>(results);
        final File directory = work;
        final boolean replace = removeAfterSave;
        final Map<Uri, byte[]> expectedSources = new HashMap<>(sourceHashes);
        int warnings = operation == null ? 0 : operation.warningCount;
        Operation job = begin("Saving beside the source files", 85);
        job.warningCount = warnings;
        new Thread(() -> {
            List<Uri> created = new ArrayList<>();
            boolean committed = false;
            try {
                Map<File, Uri> firmwareFolders = new HashMap<>();
                for (int index = 0; index < batch.size(); index++) {
                    job.check();
                    Output item = batch.get(index);
                    Uri outputParent = item.parent;
                    if (item.folder != null) {
                        outputParent = firmwareFolders.get(item.file.getParentFile());
                        if (outputParent == null) {
                            outputParent = DocumentsContract.createDocument(getContentResolver(), item.parent,
                                    DocumentsContract.Document.MIME_TYPE_DIR, item.folder);
                            if (outputParent == null) throw new IOException("Unable to create the firmware folder.");
                            firmwareFolders.put(item.file.getParentFile(), outputParent);
                            created.add(outputParent);
                        }
                    }
                    Uri uri = DocumentsContract.createDocument(getContentResolver(), outputParent,
                            "application/octet-stream", item.name);
                    if (uri == null) throw new IOException("Unable to create " + item.name);
                    created.add(uri);
                    boolean verify = replace && !item.originals.isEmpty();
                    MessageDigest sourceHash = verify ? MessageDigest.getInstance("SHA-256") : null;
                    try (InputStream file = new FileInputStream(item.file);
                         InputStream input = verify ? new DigestInputStream(file, sourceHash) : file;
                         OutputStream output = getContentResolver().openOutputStream(uri, "wt")) {
                        int start = 85 + 15 * index / batch.size();
                        int end = 85 + 15 * (index + 1) / batch.size();
                        transfer(input, output, item.file.length(), job, "Saving output", start, end - start);
                    }
                    if (verify) verifySavedFile(uri, sourceHash.digest(), job);
                }
                job.check();
                committed = true;
                Set<Uri> removed = new HashSet<>();
                int kept = 0;
                if (replace) {
                    job.report("Removing verified source files", 99);
                    Set<Uri> originals = new HashSet<>();
                    for (Output item : batch) originals.addAll(item.originals);
                    for (Uri original : originals) {
                        try {
                            byte[] expected = expectedSources.get(original);
                            if (expected != null && !job.isCancelled() && documentMatches(original, expected, job)
                                    && !job.isCancelled() && DocumentsContract.deleteDocument(getContentResolver(), original)) {
                                removed.add(original);
                            } else kept++;
                        } catch (Exception denied) {
                            kept++;
                        }
                    }
                }
                deleteTree(directory);
                int keptCount = kept;
                runOnUiThread(() -> {
                    results.clear();
                    sourceHashes.clear();
                    games.removeIf(input -> removed.contains(input.uri));
                    work = null;
                    String message = batch.size() == 1 ? "Saved " + batch.get(0).name : "Saved " + batch.size() + " files.";
                    if (keptCount > 0) message += " " + keptCount + " source file(s) kept.";
                    else if (!removed.isEmpty()) message += " Original files removed.";
                    if (warnings > 0) message += " " + warnings + " input(s) skipped.";
                    finishedConversion = true;
                    end(message, 100);
                });
            } catch (Exception error) {
                if (!committed) {
                    Collections.reverse(created);
                    for (Uri uri : created) {
                        try { DocumentsContract.deleteDocument(getContentResolver(), uri); }
                        catch (Exception ignored) { }
                    }
                }
                postFailure(job, error, "Could not save output");
            }
        }, "save-conversion").start();
    }

    private void verifySavedFile(Uri uri, byte[] expected, Operation job) throws Exception {
        job.report("Checking saved file", 99);
        if (!documentMatches(uri, expected, job)) throw new IOException("Saved file verification failed.");
    }

    private boolean documentMatches(Uri uri, byte[] expected, Operation job) throws Exception {
        MessageDigest actual = MessageDigest.getInstance("SHA-256");
        try (InputStream input = getContentResolver().openInputStream(uri)) {
            if (input == null) return false;
            byte[] buffer = new byte[1024 * 1024];
            for (int count; (count = input.read(buffer)) != -1;) {
                job.check();
                actual.update(buffer, 0, count);
            }
        }
        return MessageDigest.isEqual(expected, actual.digest());
    }

    private void stage(Uri uri, File file, Operation job, String label, int start, int span) throws IOException {
        stage(uri, file, job, label, start, span, null);
    }

    private void stage(Uri uri, File file, Operation job, String label, int start, int span, MessageDigest digest)
            throws IOException {
        job.report(label, -1);
        try (InputStream original = getContentResolver().openInputStream(uri);
             InputStream input = original != null && digest != null ? new DigestInputStream(original, digest) : original;
             OutputStream output = Files.newOutputStream(file.toPath())) {
            transfer(input, output, fileSize(uri), job, label, start, span);
        }
    }

    private void transfer(InputStream input, OutputStream output, long size, Operation job,
                          String label, int start, int span) throws IOException {
        if (input == null || output == null) throw new IOException("Unable to open the selected file.");
        byte[] buffer = new byte[1024 * 1024];
        long transferred = 0;
        for (int count; (count = input.read(buffer)) != -1;) {
            job.check();
            output.write(buffer, 0, count);
            transferred += count;
            if (size > 0) job.report(label, start + span * Math.min(1.0, (double) transferred / size));
        }
        job.check();
    }

    private Operation begin(String label, int progress) {
        busy = true;
        operation = new Operation();
        refreshControls();
        setProgress(label, progress);
        return operation;
    }

    private void setProgress(String label, int progress) {
        status.setText(label);
        meter.setProgress(progress);
        boolean showProgress = busy || progress > 0;
        meter.setVisibility(showProgress ? View.VISIBLE : View.GONE);
        percent.setVisibility(showProgress ? View.VISIBLE : View.GONE);
        percent.setText(progress + "%");
    }

    private void end(String message, int progress) {
        busy = false;
        operation = null;
        setProgress(message, progress);
        refreshControls();
    }

    private void postFailure(Operation job, Exception error, String message) {
        android.util.Log.e("SwitchROMConverter", message, error);
        runOnUiThread(() -> {
            if (job.isCancelled()) end("Cancelled.", results.isEmpty() ? 0 : 85);
            else end(message + ". " + (error.getMessage() == null ? "" : error.getMessage()),
                     results.isEmpty() ? 0 : 85);
        });
    }

    private void discardOutput() {
        if (work != null) deleteTree(work);
        results.clear();
        sourceHashes.clear();
        work = null;
    }

    private static void deleteTree(File file) {
        if (file == null) return;
        File[] children = file.listFiles();
        if (children != null) for (File child : children) deleteTree(child);
        file.delete();
    }

    @Override public void onBackPressed() {
        if (operation != null) operation.stop();
        else super.onBackPressed();
    }

    @Override protected void onDestroy() {
        if (operation != null) operation.stop();
        else discardOutput();
        super.onDestroy();
    }

    public final class Operation {
        private final CountDownLatch cancelled = new CountDownLatch(1);
        private long lastUpdate;
        private int progress;
        private String phase = "";

        private List<Input> batch = new ArrayList<>();
        private int warningCount;

        public void showGroup(int baseIndex, String rows) {
            runOnUiThread(() -> {
                if (operation != this) return;
                space(groupedFiles, 12);
                LinearLayout group = card(groupedFiles, batch.get(baseIndex).stem());
                group.addView(text("Base game", 13, MUTED, false));
                if (!rows.isEmpty()) {
                    for (String line : rows.split("\n")) {
                        String[] fields = line.split(":", 2);
                        String name = batch.get(Integer.parseInt(fields[0])).name;
                        String role = fields[1].equals("update") ? "Update" : "DLC";
                        space(group, 6);
                        group.addView(text(role + "  ·  " + name, 13, TEXT, false));
                    }
                }
            });
        }

        public void warn(int index, String message) {
            warningCount++;
            runOnUiThread(() -> {
                if (operation != this) return;
                space(groupedFiles, 12);
                LinearLayout skipped = card(groupedFiles, batch.get(index).name);
                skipped.addView(text(message, 13, MUTED, false));
            });
        }

        public boolean isCancelled() { return cancelled.getCount() == 0; }

        public boolean waitForCancellation(long millis) throws InterruptedException {
            return cancelled.await(millis, TimeUnit.MILLISECONDS);
        }

        void stop() {
            cancelled.countDown();
            status.setText("Cancelling…");
        }

        void check() throws IOException {
            if (isCancelled()) throw new IOException("Cancelled.");
        }

        public void report(String label, double value) {
            long now = SystemClock.uptimeMillis();
            int display = Math.max(progress, Math.min(99, (int) value));
            if (label.equals(phase) && (display == progress || now - lastUpdate < 75)) return;
            lastUpdate = now;
            phase = label;
            progress = display;
            runOnUiThread(() -> {
                if (operation == this && !isCancelled()) setProgress(label, display);
            });
        }
    }
}
