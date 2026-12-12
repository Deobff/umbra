package io.umbra.guifx;

import io.umbra.gui.GuiModeOptions;
import io.umbra.gui.GuiPresets;
import io.umbra.gui.GuiSwitches;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ChoiceBox;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.ToggleButton;
import javafx.scene.control.ToggleGroup;
import javafx.scene.control.Tooltip;
import javafx.scene.control.TreeCell;
import javafx.scene.control.TreeItem;
import javafx.scene.control.TreeView;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.control.SplitPane;
import javafx.scene.layout.VBox;
import javafx.scene.shape.SVGPath;
import javafx.scene.shape.Polyline;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

final class ConsoleShell {

    private static final String[][] MODULES = {
            {"Quick protection"},
            {"Names", "Names"},
            {"Data", "Strings", "Integers & MBA"},
            {"Control Flow", "Flow", "Exceptions"},
            {"Virtualization", "Virtualization", "Native"},
            {"Protection", "Archive & class encryption", "Anti-debug", "Type confusion & anti-analysis"},
            {"Compatibility", "Compatibility"},
            {"Ported layers", "Ported: strings & numbers", "Ported: salt & flow", "Ported: shape & native"},
            {"Output", "Output", "Verification"}
    };

    private final ConsoleModel model;
    private final OptionsView options;

    private final javafx.stage.Stage stage;
    private final TitleBar titleBar;

    private final TreeView<String> tree = new TreeView<String>();
    private final Label summaryGroups = new Label();
    private final Label summaryPreset = new Label();
    private final Label statusGroups = new Label("0 groups");
    private final Label statusPreset = new Label("preset · custom");

    private final TextArea outputArea = new TextArea();
    private final TextArea commandArea = new TextArea();
    private final StackPane content = new StackPane();
    private final ToggleGroup segments = new ToggleGroup();
    private final StackPane settingsStack = new StackPane();
    private Node quickNode;
    private Node optionsNode;
    private Node advancedItem;
    private int quickIndex;
    private final java.util.Map<String, CheckBox> quickBoxes =
            new java.util.LinkedHashMap<String, CheckBox>();

    private final Label ovInput = new Label("Not selected");
    private final Label ovOutput = new Label("Not selected");
    private final Label ovPreset = new Label("Balanced");
    private final Label ovStatus = new Label("Ready");
    private final Label ovGroups = new Label("0 groups");
    private final Label ovControls = new Label("0 controls");
    private final Label ovLast = new Label("Not run");
    private final ProgressBar ovBar = new ProgressBar(0);
    private final Polyline ovChart = new Polyline();
    private final java.util.List<Long> ovDurations = new java.util.ArrayList<Long>();
    private long buildStartedAt;
    private ToggleButton optionsTab;

    private final TextField inputField = new TextField();
    private final TextField outputField = new TextField();
    private final CheckBox verifyBox = new CheckBox("verify");
    private final ChoiceBox<String> presetBox = new ChoiceBox<String>();
    private final ProgressBar progress = new ProgressBar(0);
    private final FusionButton protectButton = new FusionButton("Protect");
    private final FusionButton cancelButton = new FusionButton("Cancel");

    private Process process;

    private volatile boolean cancelRequested;

    private Runnable onDone;

    ConsoleShell(javafx.stage.Stage stage, ConsoleModel model) {
        this.stage = stage;
        this.titleBar = new TitleBar(stage, FxGui.VERSION);
        this.model = model;
        this.options = new OptionsView(model);
        this.options.setOnChange(this::onOptionsChanged);
    }

    void setOnAbout(Runnable onAbout) {
        titleBar.setOnAbout(onAbout);
    }

    void setOnDone(Runnable onDone) {
        this.onDone = onDone;
    }

    Parent build() {
        BorderPane root = new BorderPane();
        root.getStyleClass().add("ux-root");
        root.setTop(titleBar);

        Node main = main();
        HBox body = new HBox(0, rail(), main);
        HBox.setHgrow(main, Priority.ALWAYS);
        body.getStyleClass().add("ux-body");
        root.setCenter(body);

        buildTree();
        selectFirstGroup();

        applyPreset(presetBox.getValue());
        refreshCommand();
        return withResizeHandles(root);
    }

    private Node iconRail() {
        VBox rail = new VBox(8);
        rail.getStyleClass().add("ux-iconrail");
        rail.setPrefWidth(54);
        rail.setMinWidth(54);
        rail.setMaxWidth(54);
        rail.setPadding(new Insets(18, 8, 14, 8));
        rail.getChildren().addAll(
                railIcon("▦", "Project", "Names"),
                railIcon("◇", "Virtualization", "Virtualization"),
                railIcon("▣", "Native", "Native"),
                railIcon("⌘", "Anti-debug", "Anti-debug"),
                railIcon("▤", "Output", "Output"));
        return rail;
    }

    private Label railIcon(String glyph, String tooltip, String group) {
        Label icon = new Label(glyph);
        icon.getStyleClass().add("ux-rail-icon");
        icon.setTooltip(new Tooltip(tooltip));
        icon.setOnMouseClicked(event -> selectGroup(group));
        return icon;
    }

    private void selectGroup(String title) {
        if (tree.getRoot() == null) return;
        for (TreeItem<String> item : tree.getRoot().getChildren()) {
            if (stripCount(item.getValue()).equals(title)) {
                tree.getSelectionModel().select(item);
                return;
            }
            for (TreeItem<String> child : item.getChildren()) {
                if (stripCount(child.getValue()).equals(title)) {
                    item.setExpanded(true);
                    tree.getSelectionModel().select(child);
                    return;
                }
            }
        }
    }

    private Node statusBar() {
        Label engine = new Label("Java 8+ · ASM");
        engine.getStyleClass().add("ux-statusbar-meta");
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        Label preset = new Label("Preset: " + (model.preset == null ? "Custom" : model.preset));
        preset.getStyleClass().add("ux-statusbar-meta");
        HBox bar = new HBox(18, statusGroups, statusPreset, spacer, engine, preset);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.getStyleClass().add("ux-statusbar");
        return bar;
    }

    private Node main() {
        VBox box = new VBox(0);
        box.getStyleClass().add("ux-main");
        VBox.setVgrow(box, Priority.ALWAYS);
        box.getChildren().add(toolbar());
        quickNode = quick();
        optionsNode = options.node();
        settingsStack.getChildren().addAll(quickNode, optionsNode);
        showSettings(quickNode);
        Node console = console();
        SplitPane split = new SplitPane(settingsStack, console);
        split.setOrientation(Orientation.VERTICAL);
        split.setDividerPositions(0.66);
        split.getStyleClass().add("ux-split");
        VBox.setVgrow(split, Priority.ALWAYS);
        box.getChildren().add(split);
        return box;
    }

    private Node toolbar() {
        inputField.setPromptText("Input JAR");
        outputField.setPromptText("Output JAR");
        inputField.getStyleClass().add("ux-field");
        outputField.getStyleClass().add("ux-field");
        inputField.textProperty().addListener((obs, old, next) -> {
            model.input = next;
            refreshCommand();
        });
        outputField.textProperty().addListener((obs, old, next) -> {
            model.output = next;
            refreshCommand();
        });

        HBox input = new HBox(8, compactCaption("Input"), inputField, browse(inputField, "Select the jar to protect"));
        HBox.setHgrow(inputField, Priority.ALWAYS);
        HBox.setHgrow(input, Priority.ALWAYS);
        HBox output = new HBox(8, compactCaption("Output"), outputField, browse(outputField, "Select the protected jar"));
        HBox.setHgrow(outputField, Priority.ALWAYS);
        HBox.setHgrow(output, Priority.ALWAYS);
        VBox paths = new VBox(6, input, output);

        presetBox.getItems().addAll(GuiPresets.NAMES);
        presetBox.setValue(model.preset);
        presetBox.setPrefWidth(126);
        presetBox.getStyleClass().add("ux-choice");
        presetBox.valueProperty().addListener((obs, old, next) -> applyPreset(next));

        verifyBox.setSelected(true);
        verifyBox.selectedProperty().addListener((obs, old, next) -> {
            model.verify = next;
            refreshCommand();
        });

        progress.setPrefWidth(110);
        progress.setVisible(false);
        protectButton.getStyleClass().add("ux-primary");
        protectButton.setOnAction(event -> protect());
        Motion.press(protectButton);
        cancelButton.getStyleClass().add("ux-ghost");
        cancelButton.setDisable(true);
        cancelButton.setOnAction(event -> cancel());
        Motion.press(cancelButton);

        Region actionSpacer = new Region();
        HBox.setHgrow(actionSpacer, Priority.ALWAYS);
        HBox actions = new HBox(8, compactCaption("Preset"), presetBox, verifyBox, progress,
                actionSpacer, cancelButton, protectButton);
        actions.setAlignment(Pos.CENTER_LEFT);

        VBox bar = new VBox(8, paths, actions);
        bar.getStyleClass().add("ux-toolbar");
        return bar;
    }

    private Label compactCaption(String text) {
        Label label = new Label(text);
        label.getStyleClass().add("ux-caption-inline");
        label.setMinWidth(44);
        return label;
    }

    private Node quick() {
        VBox page = new VBox(14);
        page.getStyleClass().add("ux-quick");
        page.setPadding(new Insets(18, 18, 18, 18));

        Label title = new Label("Quick protection");
        title.getStyleClass().add("ux-quick-title");
        Label hint = new Label("Start with the decisions that matter. Full tuning lives under Advanced.");
        hint.getStyleClass().add("ux-quick-hint");
        hint.setWrapText(true);
        page.getChildren().addAll(title, hint);

        quickIndex = 0;
        quickBoxes.clear();
        VBox rows = new VBox(0);
        rows.getStyleClass().add("ux-quick-rows");
        rows.getChildren().addAll(
                quickToggle("rename", "Rename classes and members",
                        "Strip class, method and field names."),
                quickToggle("strings", "Encrypt strings",
                        "Per-site string payloads with wipe and trace hiding."),
                quickToggle("integers", "Encrypt integers",
                        "Hide numeric constants behind runtime decoders."),
                quickToggle("flow", "Control-flow obfuscation",
                        "Opaque predicates and block rewriting."),
                quickToggle("flatten", "Flatten control flow",
                        "Convert blocks into a dispatcher state machine."),
                quickToggle("vm2", "Bytecode virtualization",
                        "Run selected methods in the stack VM."),
                quickToggle("classEnc", "Encrypt class archive",
                        "Seal bytecode in an in-memory payload loader."),
                quickToggle("antiDebug", "Anti-debug guard",
                        "Native guard, attach checks and dump protection."),
                quickToggle("verify", "Verify output",
                        "Reject malformed output before it leaves the build."));
        page.getChildren().add(rows);


        ScrollPane scroll = new ScrollPane(page);
        scroll.setFitToWidth(true);
        scroll.getStyleClass().add("ux-scroll");
        return scroll;
    }

    private HBox quickToggle(String id, String label, String hint) {
        GuiSwitches.Toggle toggle = findToggle(id);
        CheckBox box = new CheckBox();
        box.getStyleClass().add("ux-quick-check");
        boolean on = toggle == null
                ? Boolean.TRUE.equals(model.toggles.get(id))
                : Boolean.TRUE.equals(model.toggles.get(toggle.id));
        if ("verify".equals(id)) on = model.verify;
        box.setSelected(on);
        quickBoxes.put(id, box);
        box.selectedProperty().addListener((obs, old, next) -> {
            if ("verify".equals(id)) {
                model.verify = next;
                verifyBox.setSelected(next);
            } else if (toggle != null) {
                model.toggles.put(toggle.id, next);
            }
            refreshCommand();
        });
        Label name = new Label(label);
        name.getStyleClass().add("ux-quick-label");
        Label sub = new Label(hint);
        sub.getStyleClass().add("ux-quick-hint");
        sub.setWrapText(true);
        VBox text = new VBox(2, name, sub);
        HBox.setHgrow(text, Priority.ALWAYS);
        Label index = new Label(String.format("%02d", Integer.valueOf(++quickIndex)));
        index.getStyleClass().add("ux-quick-index");
        HBox row = new HBox(12, index, text, box);
        row.setAlignment(Pos.CENTER_LEFT);
        row.getStyleClass().add("ux-quick-row");
        return row;
    }

    private GuiSwitches.Toggle findToggle(String id) {
        for (GuiSwitches.GroupDef group : GuiSwitches.groups()) {
            for (GuiSwitches.Toggle toggle : group.toggles) {
                if (toggle.id.equals(id)) return toggle;
            }
        }
        return null;
    }

    private void onOptionsChanged() {
        refreshCommand();
        refreshQuick();
    }

    private void refreshQuick() {
        for (java.util.Map.Entry<String, CheckBox> entry : quickBoxes.entrySet()) {
            CheckBox box = entry.getValue();
            if ("verify".equals(entry.getKey())) {
                box.setSelected(model.verify);
            } else {
                GuiSwitches.Toggle toggle = findToggle(entry.getKey());
                if (toggle != null) {
                    box.setSelected(Boolean.TRUE.equals(model.toggles.get(toggle.id)));
                }
            }
        }
    }

    private void showSettings(Node node) {
        for (Node child : settingsStack.getChildren()) {
            child.setVisible(child == node);
            child.setManaged(child == node);
        }
    }

    private void selectAdvanced() {
        if (tree.getRoot() == null) return;
        for (TreeItem<String> item : tree.getRoot().getChildren()) {
            if (!item.getChildren().isEmpty()) {
                item.setExpanded(true);
                tree.getSelectionModel().select(item.getChildren().get(0));
                return;
            }
        }
    }

    private Node console() {
        ToggleGroup tabs = new ToggleGroup();
        ToggleButton log = new ToggleButton("Log");
        ToggleButton command = new ToggleButton("Command");
        log.setToggleGroup(tabs);
        command.setToggleGroup(tabs);
        log.setSelected(true);
        log.getStyleClass().add("ux-console-tab");
        command.getStyleClass().add("ux-console-tab");
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        HBox head = new HBox(4, log, command, spacer);
        head.getStyleClass().add("ux-console-head");

        StackPane stack = new StackPane(commandArea, outputArea);
        stack.getStyleClass().add("ux-console-body");
        outputArea.setVisible(true);
        commandArea.setVisible(false);
        commandArea.setManaged(false);
        log.setOnAction(event -> {
            tabs.selectToggle(log);
            outputArea.setVisible(true);
            commandArea.setVisible(false);
            commandArea.setManaged(false);
        });
        command.setOnAction(event -> {
            tabs.selectToggle(command);
            refreshCommand();
            commandArea.setVisible(true);
            commandArea.setManaged(true);
            outputArea.setVisible(false);
        });
        VBox pane = new VBox(0, head, stack);
        VBox.setVgrow(stack, Priority.ALWAYS);
        pane.getStyleClass().add("ux-console");
        return pane;
    }


    private javafx.scene.Parent withResizeHandles(javafx.scene.Parent body) {
        StackPane frame = new StackPane(body);
        frame.getStyleClass().add("ux-frame");
        javafx.scene.shape.Rectangle clip = new javafx.scene.shape.Rectangle();
        clip.setArcWidth(18);
        clip.setArcHeight(18);
        clip.widthProperty().bind(frame.widthProperty());
        clip.heightProperty().bind(frame.heightProperty());
        frame.setClip(clip);
        Region right = new Region();
        right.setCursor(javafx.scene.Cursor.E_RESIZE);
        right.setMinWidth(6);
        right.setMaxWidth(6);
        right.setMaxHeight(Double.MAX_VALUE);
        StackPane.setAlignment(right, Pos.CENTER_RIGHT);
        final double[] grab = new double[2];
        right.setOnMousePressed(event -> grab[0] = stage.getWidth() - event.getScreenX());
        right.setOnMouseDragged(event -> stage.setWidth(
                Math.max(stage.getMinWidth(), grab[0] + event.getScreenX())));

        Region bottom = new Region();
        bottom.setCursor(javafx.scene.Cursor.S_RESIZE);
        bottom.setMinHeight(6);
        bottom.setMaxHeight(6);
        bottom.setMaxWidth(Double.MAX_VALUE);
        StackPane.setAlignment(bottom, Pos.BOTTOM_CENTER);
        bottom.setOnMousePressed(event -> grab[1] = stage.getHeight() - event.getScreenY());
        bottom.setOnMouseDragged(event -> stage.setHeight(
                Math.max(stage.getMinHeight(), grab[1] + event.getScreenY())));

        Region corner = new Region();
        corner.setCursor(javafx.scene.Cursor.SE_RESIZE);
        corner.setMinWidth(14);
        corner.setMinHeight(14);
        corner.setMaxWidth(14);
        corner.setMaxHeight(14);
        StackPane.setAlignment(corner, Pos.BOTTOM_RIGHT);
        corner.setOnMousePressed(event -> {
            grab[0] = stage.getWidth() - event.getScreenX();
            grab[1] = stage.getHeight() - event.getScreenY();
        });
        corner.setOnMouseDragged(event -> {
            stage.setWidth(Math.max(stage.getMinWidth(), grab[0] + event.getScreenX()));
            stage.setHeight(Math.max(stage.getMinHeight(), grab[1] + event.getScreenY()));
        });

        frame.getChildren().addAll(right, bottom, corner);
        return frame;
    }

    private Node rail() {
        Label caption = new Label("CONFIGURATION");
        caption.getStyleClass().add("ux-caption");
        VBox.setVgrow(tree, Priority.ALWAYS);
        tree.getStyleClass().add("ux-tree");
        tree.setShowRoot(false);
        tree.setCellFactory(view -> {
            TreeCell<String> cell = new TreeCell<String>() {
                @Override
                protected void updateItem(String item, boolean empty) {
                    super.updateItem(item, empty);
                    setText(empty ? null : item);
                }
            };
            cell.setOnMousePressed(event -> {
                if (event.getButton() == javafx.scene.input.MouseButton.SECONDARY
                        && cell.getTreeItem() != null) {
                    TreeItem<String> item = cell.getTreeItem();
                    if (item.getParent() == view.getRoot() && !item.getChildren().isEmpty()) {
                        item.setExpanded(!item.isExpanded());
                        event.consume();
                    }
                }
            });
            return cell;
        });

        VBox rail = new VBox(10, caption, tree);
        rail.setPrefWidth(Tokens.RAIL_WIDTH);
        rail.setMinWidth(Tokens.RAIL_WIDTH);
        rail.getStyleClass().add("ux-rail");
        return rail;
    }

    private Node workspace() {
        optionsTab = segment("Options");
        ToggleButton commandTab = segment("Command");
        ToggleButton outputTab = segment("Output");
        optionsTab.setSelected(true);
        HBox strip = new HBox(4, optionsTab, commandTab, outputTab);
        strip.getStyleClass().add("ux-segments");

        commandArea.getStyleClass().add("ux-mono");
        commandArea.setEditable(false);
        commandArea.setWrapText(true);
        outputArea.getStyleClass().add("ux-mono");
        outputArea.setEditable(false);

        Node commandPane = padded(commandArea);
        Node outputPane = padded(outputArea);
        Node optionsPane = options.node();
        content.getChildren().addAll(optionsPane, commandPane, outputPane);
        show(optionsPane);

        optionsTab.setOnAction(event -> {
            segments.selectToggle(optionsTab);
            show(optionsPane);
        });
        commandTab.setOnAction(event -> {
            segments.selectToggle(commandTab);
            show(commandPane);
            refreshCommand();
        });
        outputTab.setOnAction(event -> {
            segments.selectToggle(outputTab);
            show(outputPane);
        });

        VBox workspace = new VBox(12, strip, content);
        VBox.setVgrow(content, Priority.ALWAYS);
        workspace.getStyleClass().add("ux-workspace");
        return workspace;
    }

    private ToggleButton segment(String text) {
        ToggleButton button = new ToggleButton(text);
        button.setToggleGroup(segments);
        button.getStyleClass().add("ux-segment");
        return button;
    }

    private static Node padded(Node node) {
        VBox box = new VBox(node);
        VBox.setVgrow(node, Priority.ALWAYS);
        box.setPadding(new Insets(2, 2, 2, 2));
        box.getStyleClass().add("ux-card");
        return box;
    }

    private void show(Node node) {
        for (Node child : content.getChildren()) {
            child.setVisible(child == node);
            child.setManaged(child == node);
        }
        Motion.swap(node);
    }

    private Node actions() {
        inputField.setPromptText("jar to protect");
        outputField.setPromptText("protected jar");
        inputField.getStyleClass().add("ux-field");
        outputField.getStyleClass().add("ux-field");
        inputField.textProperty().addListener((obs, old, next) -> {
            model.input = next;
            refreshCommand();
        });
        outputField.textProperty().addListener((obs, old, next) -> {
            model.output = next;
            refreshCommand();
        });

        GridPane targets = new GridPane();
        targets.setHgap(10);
        targets.setVgap(8);
        ColumnConstraints labels = new ColumnConstraints();
        labels.setMinWidth(46);
        ColumnConstraints fields = new ColumnConstraints();
        fields.setHgrow(Priority.ALWAYS);
        fields.setFillWidth(true);
        ColumnConstraints browse = new ColumnConstraints();
        targets.getColumnConstraints().addAll(labels, fields, browse);
        targets.add(caption("input"), 0, 0);
        targets.add(inputField, 1, 0);
        targets.add(browse(inputField, "Select the jar to protect"), 2, 0);
        targets.add(caption("output"), 0, 1);
        targets.add(outputField, 1, 1);
        targets.add(browse(outputField, "Select the protected jar"), 2, 1);
        targets.getStyleClass().add("ux-targets");

        presetBox.getItems().addAll(GuiPresets.NAMES);
        presetBox.setValue(model.preset);
        presetBox.setPrefWidth(148);
        presetBox.getStyleClass().add("ux-choice");
        presetBox.valueProperty().addListener((obs, old, next) -> applyPreset(next));

        verifyBox.setSelected(true);
        verifyBox.selectedProperty().addListener((obs, old, next) -> {
            model.verify = next;
            refreshCommand();
        });

        progress.setPrefWidth(160);
        progress.setVisible(false);

        protectButton.getStyleClass().add("ux-primary");
        protectButton.setOnAction(event -> protect());
        Motion.press(protectButton);
        cancelButton.getStyleClass().add("ux-ghost");
        cancelButton.setDisable(true);
        cancelButton.setOnAction(event -> cancel());
        Motion.press(cancelButton);

        HBox left = new HBox(8, caption("preset"), presetBox, verifyBox);
        left.setAlignment(Pos.CENTER_LEFT);
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        HBox bar = new HBox(12, left, spacer, progress, cancelButton, protectButton);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.getStyleClass().add("ux-actionbar");

        VBox bottom = new VBox(10, targets, bar);
        bottom.getStyleClass().add("ux-bottom");
        return bottom;
    }

    private static Label caption(String text) {
        Label label = new Label(text);
        label.getStyleClass().add("ux-caption-inline");
        return label;
    }

    private Button browse(TextField target, String title) {
        FusionButton button = new FusionButton("…");
        button.getStyleClass().add("ux-ghost");
        Motion.press(button);
        button.setOnAction(event -> {
            javafx.stage.FileChooser chooser = new javafx.stage.FileChooser();
            chooser.setTitle(title);
            chooser.getExtensionFilters().add(
                    new javafx.stage.FileChooser.ExtensionFilter("JAR", "*.jar"));
            File file = chooser.showOpenDialog(button.getScene().getWindow());
            if (file != null) {
                target.setText(file.getAbsolutePath());
            }
        });
        return button;
    }

    private void buildTree() {

        java.util.List<String> titles = new java.util.ArrayList<String>();
        java.util.Map<String, Integer> counts = new java.util.LinkedHashMap<String, Integer>();
        java.util.Set<String> specKeys = model.specKeys();
        for (GuiModeOptions.Group group : GuiModeOptions.groups()) {
            if (!titles.contains(group.title)) {
                titles.add(group.title);
                counts.put(group.title, Integer.valueOf(0));
            }
            int visible = 0;
            for (GuiModeOptions.Spec spec : group.specs) {
                if (!spec.uiOnly()) {
                    visible++;
                }
            }
            counts.put(group.title, Integer.valueOf(counts.get(group.title).intValue() + visible));
        }
        for (GuiSwitches.GroupDef def : GuiSwitches.groups()) {
            if (def.toggles.isEmpty()) {
                continue;
            }

            int visible = 0;
            for (GuiSwitches.Toggle toggle : def.toggles) {
                if (toggle.key == null || !specKeys.contains(toggle.key)) {
                    visible++;
                }
            }
            if (visible == 0) {
                continue;
            }
            if (!titles.contains(def.title)) {
                titles.add(def.title);
                counts.put(def.title, Integer.valueOf(0));
            }
            counts.put(def.title, Integer.valueOf(counts.get(def.title).intValue() + visible));
        }
        TreeItem<String> root = new TreeItem<String>("groups");
        TreeItem<String> quick = new TreeItem<String>("Quick protection");
        int switches = 0;
        for (String title : titles) switches += counts.get(title).intValue();
        root.getChildren().add(quick);
        for (String[] module : MODULES) {
            if (module[0].equals("Quick protection")) continue;
            TreeItem<String> moduleItem = new TreeItem<String>(module[0]);
            for (int i = 1; i < module.length; i++) {
                String group = module[i];
                if (counts.containsKey(group)) {
                    moduleItem.getChildren().add(new TreeItem<String>(group + "  " + counts.get(group)));
                }
            }
            if (!moduleItem.getChildren().isEmpty()) {
                moduleItem.setExpanded(false);
                root.getChildren().add(moduleItem);
            }
        }
        tree.setRoot(root);
        summaryGroups.setText(titles.size() + " groups · " + switches + " controls");
        ovGroups.setText(titles.size() + " groups");
        ovControls.setText(switches + " controls");
        statusGroups.setText(titles.size() + " groups");
        if (!titles.isEmpty()) options.show(titles.get(0));
        tree.getSelectionModel().selectedItemProperty().addListener((obs, old, next) -> {
            if (next == null) return;
            if (next == quick) {
                showSettings(quickNode);
                return;
            }
            showSettings(optionsNode);
            if (next.getParent() == root && !next.getChildren().isEmpty()) {
                options.show(stripCount(next.getChildren().get(0).getValue()));
                return;
            }
            options.show(stripCount(next.getValue()));
        });
    }

    private void selectFirstGroup() {
        if (tree.getRoot() != null && !tree.getRoot().getChildren().isEmpty()) {
            tree.getSelectionModel().select(tree.getRoot().getChildren().get(0));
            showSettings(quickNode);
        }
    }

    private static String stripCount(String label) {
        int cut = label.lastIndexOf("  ");
        return cut > 0 ? label.substring(0, cut) : label;
    }

    private void applyPreset(String preset) {
        model.preset = preset;
        summaryPreset.setText("preset · " + (preset == null ? "custom" : preset.toLowerCase(Locale.ROOT)));
        statusPreset.setText("preset · " + (preset == null ? "custom" : preset.toLowerCase(Locale.ROOT)));
        if (preset == null || "Custom".equalsIgnoreCase(preset)) {
            refreshCommand();
            return;
        }
        Map<String, String> values = model.presetValues(preset);
        if (values.isEmpty()) {
            log("!! preset values unavailable for " + preset);
            refreshCommand();
            return;
        }
        model.applyPresetValues(values);
        options.refresh();
        refreshCommand();
        refreshQuick();
    }

    private void refreshCommand() {
        commandArea.setText(model.command());
        ovInput.setText(model.input.trim().isEmpty() ? "Not selected" : model.input.trim());
        ovOutput.setText(model.output.trim().isEmpty() ? "Not selected" : model.output.trim());
        ovPreset.setText(model.preset == null ? "Custom" : model.preset);
    }

    void protect() {
        if (process != null) {
            return;
        }
        if (model.input.trim().isEmpty() || model.output.trim().isEmpty()) {
            log("!! set the input and output jar first");
            return;
        }
        List<String> argv = new ArrayList<String>();
        argv.add("java");
        argv.add("-jar");
        argv.add(model.jarPath);
        argv.add("-i");
        argv.add(model.input.trim());
        argv.add("-o");
        argv.add(model.output.trim());
        argv.addAll(model.engineArguments());
        log("> " + model.command());
        protectButton.setDisable(true);
        cancelButton.setDisable(false);
        progress.setVisible(true);
        progress.setProgress(ProgressBar.INDETERMINATE_PROGRESS);
        ovBar.setProgress(ProgressBar.INDETERMINATE_PROGRESS);
        buildStartedAt = System.currentTimeMillis();
        setStatus("protecting", "busy");
        Thread worker = new Thread(() -> watch(argv), "umbra-fx-worker");
        worker.setDaemon(true);
        worker.start();
    }

    void cancel() {
        Process running = process;
        if (running != null) {

            cancelRequested = true;
            running.destroy();
            log("!! cancelled");
        }
    }

    private static final int CAPTURED_LINES = 2000;

    private static final Pattern REASON_LINE = Pattern.compile("^\\[ERROR\\] \\S.*");

    private static final Pattern LEGACY_LINE = Pattern.compile(
            "^Umbra (failed|crashed|ran out of stack|ran out of memory).*");

    private static final Pattern CAUSE_LINE = Pattern.compile("^\\s*Caused by: \\S.*");

    private static final Pattern DETAIL_LINE = Pattern.compile("^\\[ERROR\\]  +\\S.*");

    private static final Pattern VERIFY_LINE = Pattern.compile(
            "(?i)^(verification|verify) failed.*");

    private static final Pattern THREAD_LINE = Pattern.compile("^Exception in thread .*");

    private static final Pattern THROWABLE_LINE = Pattern.compile(
            "^[A-Za-z_$][A-Za-z0-9_$.]*[A-Za-z_$][A-Za-z0-9_$]*(Exception|Error|Throwable)(: .*)?$");

    private static final Pattern FAILURE_WORDS = Pattern.compile(
            "(?i)(fail|failure|error|exception|denied|refused|invalid|cannot|could not|"
            + " unable|missing|unsupported|abort|timeout|timed out)"
            + "|失败|错误|异常|无法|不能|不支持|中止|超时");

    private void watch(List<String> argv) {

        List<String> captured = new ArrayList<String>();
        int exit = -1;
        String startupFailure = null;
        try {
            ProcessBuilder builder = new ProcessBuilder(argv);

            builder.redirectErrorStream(true);
            process = builder.start();

            Charset charset = Charset.defaultCharset();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream(), charset))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    captured.add(line);

                    if (captured.size() > CAPTURED_LINES) {
                        captured.subList(0, CAPTURED_LINES / 2).clear();
                    }
                    String current = line;
                    Platform.runLater(() -> log(current));
                }
            }
            exit = process.waitFor();
        } catch (Throwable failure) {

            startupFailure = describeFailure(failure);
            String message = startupFailure;
            Platform.runLater(() -> log("!! " + message));
        } finally {
            int code = exit;
            boolean cancelled = cancelRequested;
            cancelRequested = false;
            process = null;
            String reason = null;
            if (code != 0) {
                if (cancelled) {
                    reason = "stopped by the user";
                } else if (startupFailure != null) {
                    reason = startupFailure;
                } else {
                    reason = failureReason(captured);
                }
            }
            String status;
            String kind;
            String finish;
            if (code == 0) {
                status = "done";
                kind = "ok";
                finish = "== done";
            } else if (cancelled) {
                status = "cancelled";
                kind = "err";
                finish = "== cancelled";
            } else if (code == -1) {
                status = "not started";
                kind = "err";
                finish = "== the engine did not start";
            } else {
                status = "exit " + code;
                kind = "err";
                finish = "== finished with exit " + code;
            }
            if (reason != null) {
                finish = finish + ": " + reason;
                status = status + " · " + shorten(reason, 44);
            }
            final String finalStatus = status;
            final String finalKind = kind;
            final String finalLine = finish;
            Platform.runLater(() -> {
                if (buildStartedAt > 0) {
                    recordBuildDuration(System.currentTimeMillis() - buildStartedAt);
                    buildStartedAt = 0;
                }
                protectButton.setDisable(false);
                cancelButton.setDisable(true);
                progress.setVisible(false);
                setStatus(finalStatus, finalKind);
                log(finalLine);
                if (onDone != null) {
                    onDone.run();
                }
            });
        }
    }

    static String failureReason(List<String> lines) {
        String reason = lastMatching(lines, REASON_LINE);
        if (reason == null) {
            reason = lastMatching(lines, CAUSE_LINE);
        }
        if (reason == null) {
            reason = lastMatching(lines, LEGACY_LINE);
        }
        if (reason == null) {
            reason = lastMatching(lines, DETAIL_LINE);
        }
        if (reason == null) {
            reason = lastMatching(lines, VERIFY_LINE);
        }
        if (reason == null) {
            reason = lastMatching(lines, THREAD_LINE);
        }
        if (reason == null) {
            reason = lastMatching(lines, THROWABLE_LINE);
        }
        if (reason == null) {
            reason = lastContaining(lines, FAILURE_WORDS);
        }
        if (reason == null) {
            reason = lastNonBlank(lines);
        }
        return reason == null ? "the engine exited without printing a message" : unlabelled(reason);
    }

    private static String unlabelled(String line) {
        String text = line.trim();
        while (text.startsWith("[ERROR]") || text.startsWith("[error]")) {
            text = text.substring("[ERROR]".length()).trim();
        }
        return text;
    }

    private static String lastMatching(List<String> lines, Pattern pattern) {
        for (int i = lines.size() - 1; i >= 0; i--) {
            String line = lines.get(i);
            if (speaks(line) && pattern.matcher(line).matches()) {
                return line.trim();
            }
        }
        return null;
    }

    private static String lastContaining(List<String> lines, Pattern pattern) {
        for (int i = lines.size() - 1; i >= 0; i--) {
            String line = lines.get(i);
            if (speaks(line) && pattern.matcher(line).find()) {
                return line.trim();
            }
        }
        return null;
    }

    private static String lastNonBlank(List<String> lines) {
        for (int i = lines.size() - 1; i >= 0; i--) {
            String line = lines.get(i);
            if (speaks(line)) {
                return line.trim();
            }
        }
        return null;
    }

    private static boolean speaks(String line) {
        String trimmed = line == null ? "" : line.trim();
        return !trimmed.isEmpty() && !trimmed.endsWith(": null") && !trimmed.equals("null");
    }

    private static String describeFailure(Throwable failure) {
        String message = failure.getMessage();
        if (message == null || message.trim().isEmpty()) {
            return failure.toString();
        }
        return failure.getClass().getName() + ": " + message.trim();
    }

    private static String shorten(String text, int max) {
        String flat = text.replace('\r', ' ').replace('\n', ' ').trim();
        return flat.length() <= max ? flat : flat.substring(0, max - 1) + "…";
    }

    void log(String line) {
        outputArea.appendText(line + System.lineSeparator());
        outputArea.setScrollTop(Double.MAX_VALUE);
    }

    String logText() {
        return outputArea.getText();
    }

    private void recordBuildDuration(long millis) {
        ovDurations.add(Long.valueOf(millis));
        while (ovDurations.size() > 8) ovDurations.remove(0);
        double max = 1;
        for (Long value : ovDurations) max = Math.max(max, value.longValue());
        ovChart.getPoints().clear();
        double width = 260;
        double height = 40;
        int count = ovDurations.size();
        if (count == 1) {
            ovChart.getPoints().addAll(0.0, height - 4, width, height - 4);
        } else {
            for (int i = 0; i < count; i++) {
                double x = i * (width / Math.max(1, count - 1));
                double y = height - 4 - (ovDurations.get(i).longValue() / max) * (height - 8);
                ovChart.getPoints().addAll(x, y);
            }
        }
    }

    void setStatus(String text, String kind) {
        titleBar.setStatus(text, kind);
        ovStatus.setText(text);
        ovStatus.getStyleClass().removeAll("ux-tag-ok", "ux-tag-idle");
        ovStatus.getStyleClass().add("ok".equals(kind) ? "ux-tag-ok" : "ux-tag-idle");
        ovLast.setText("Just now");
        if (!"busy".equals(kind)) ovBar.setProgress(0);
    }

    void prefill(String input, String output, String preset) {
        if (input != null && !input.isEmpty()) {
            inputField.setText(input);
            model.input = input;
        }
        if (output != null && !output.isEmpty()) {
            outputField.setText(output);
            model.output = output;
        }
        if (preset != null) {
            for (String name : GuiPresets.NAMES) {
                if (name.equalsIgnoreCase(preset)) {
                    presetBox.setValue(name);
                    break;
                }
            }
        }
    }

    List<ScrollPane> scrollPanes() {
        List<ScrollPane> panes = new ArrayList<ScrollPane>();
        for (Node child : content.getChildren()) {
            if (child instanceof ScrollPane) {
                panes.add((ScrollPane) child);
            }
        }
        return panes;
    }

    String commandPreview() {
        return model.command();
    }

    List<String> auditOptions() {
        List<String> report = new ArrayList<String>();
        options.clearIssues();
        java.util.Set<String> specKeys = model.specKeys();

        for (GuiSwitches.GroupDef def : GuiSwitches.groups()) {
            if (def.toggles.isEmpty()) {
                continue;
            }
            int renderable = 0;
            for (GuiSwitches.Toggle toggle : def.toggles) {
                if (toggle.key == null || !specKeys.contains(toggle.key)) {
                    renderable++;
                }
            }
            if (renderable == 0) {
                continue;
            }
            options.show(def.title);
            if (options.rowCount() < renderable) {
                report.add("group '" + def.title + "' rendered " + options.rowCount()
                        + " rows for " + renderable + " switches");
            }
        }

        for (GuiSwitches.GroupDef def : GuiSwitches.groups()) {
            for (GuiSwitches.Toggle toggle : def.toggles) {
                if (toggle.key != null && specKeys.contains(toggle.key)) {
                    report.add("note: toggle '" + toggle.id + "' (" + def.title + ") shares its key "
                            + toggle.key + " with a spec; the spec control owns it");
                }
            }
        }
        for (GuiModeOptions.Group group : GuiModeOptions.groups()) {
            for (GuiModeOptions.Spec spec : group.specs) {
                if (spec.uiOnly() && spec.key != null) {
                    report.add(group.title + " / " + spec.id
                            + ": ui-only spec carries an engine key '" + spec.key + "'");
                }
                if (spec.label == null || spec.label.trim().isEmpty()) {
                    report.add(group.title + " / " + spec.id + ": empty label");
                }
            }
            options.show(group.title);
            if (options.rowCount() == 0) {
                report.add(group.title + ": no controls rendered");
            }
        }
        report.addAll(options.issues());

        report.addAll(layoutAudit());
        return report;
    }

    List<String> sliderGeometry() {

        for (int pass = 0; pass < 2; pass++) {
            content.applyCss();
            content.layout();
        }
        return options.sliderGeometry();
    }

    void settleLayout() {
        options.refresh();
        for (int pass = 0; pass < 2; pass++) {
            content.applyCss();
            content.layout();
        }

        relayoutSliders(content);
        content.layout();
    }

    private static void relayoutSliders(Node node) {
        if (node instanceof javafx.scene.control.Slider) {
            node.applyCss();
            ((javafx.scene.Parent) node).layout();
        }
        if (node instanceof javafx.scene.Parent) {
            for (Node child : ((javafx.scene.Parent) node).getChildrenUnmodifiable()) {
                relayoutSliders(child);
            }
        }
    }

    private static String textOf(Node node) {
        StringBuilder text = new StringBuilder();
        if (node instanceof Label) {
            text.append(((Label) node).getText()).append(' ');
        }
        if (node instanceof javafx.scene.Parent) {
            for (Node child : ((javafx.scene.Parent) node).getChildrenUnmodifiable()) {
                text.append(textOf(child));
            }
        }
        return text.toString();
    }

    List<String> nodesInBand(double fromY, double toY) {
        List<String> out = new ArrayList<String>();
        javafx.scene.Parent root = content.getScene() == null ? null : content.getScene().getRoot();
        if (root == null) {
            return out;
        }
        for (int pass = 0; pass < 2; pass++) {
            root.applyCss();
            root.layout();
        }
        collectBand(root, fromY, toY, out);
        return out;
    }

    private static void collectBand(Node node, double fromY, double toY, List<String> out) {
        javafx.geometry.Bounds bounds = node.localToScene(node.getLayoutBounds());
        if (bounds.getMaxY() < fromY || bounds.getMinY() > toY) {
            return;
        }
        if (node instanceof javafx.scene.control.Slider) {
            javafx.scene.control.Slider slider = (javafx.scene.control.Slider) node;
            String track = "no-track";
            for (Node child : slider.getChildrenUnmodifiable()) {
                if (child.getStyleClass().contains("track")) {
                    javafx.geometry.Bounds tb = child.localToScene(child.getLayoutBounds());
                    track = Math.round(tb.getWidth()) + "x" + Math.round(tb.getHeight())
                            + "@" + Math.round(tb.getMinX());
                }
            }
            out.add("Slider width=" + Math.round(slider.getWidth())
                    + " pref=" + Math.round(slider.prefWidth(-1))
                    + " max=" + Math.round(slider.getMaxWidth())
                    + " track=" + track
                    + " [" + Math.round(bounds.getMinX()) + "," + Math.round(bounds.getMinY())
                    + " " + Math.round(bounds.getWidth()) + "x" + Math.round(bounds.getHeight()) + "]");
        }
        if (node instanceof Region) {
            Region region = (Region) node;
            if (region.getBackground() != null || region.getBorder() != null) {
                out.add(region.getClass().getSimpleName()
                        + " " + region.getStyleClass()
                        + " [" + Math.round(bounds.getMinX()) + "," + Math.round(bounds.getMinY())
                        + " " + Math.round(bounds.getWidth()) + "x" + Math.round(bounds.getHeight()) + "]");
            }
        }
        if (node instanceof javafx.scene.Parent) {
            for (Node child : ((javafx.scene.Parent) node).getChildrenUnmodifiable()) {
                collectBand(child, fromY, toY, out);
            }
        }
    }

    List<String> layoutAudit() {
        List<String> report = new ArrayList<String>();
        List<String> titles = new ArrayList<String>();
        for (GuiModeOptions.Group group : GuiModeOptions.groups()) {
            titles.add(group.title);
        }
        for (GuiSwitches.GroupDef def : GuiSwitches.groups()) {
            if (!def.toggles.isEmpty() && !titles.contains(def.title)) {
                titles.add(def.title);
            }
        }
        for (String title : titles) {
            options.show(title);

            for (int pass = 0; pass < 2; pass++) {
                content.applyCss();
                content.layout();
            }
            report.addAll(options.layoutIssues());
        }
        if (!titles.isEmpty()) {
            options.show(titles.get(0));
        }
        return report;
    }

    private List<String> unusedAuditTail() {
        List<String> report = new ArrayList<String>();
        Map<String, Integer> keys = new java.util.LinkedHashMap<String, Integer>();
        for (GuiModeOptions.Group group : GuiModeOptions.groups()) {
            for (GuiModeOptions.Spec spec : group.specs) {
                if (spec.key == null) {
                    continue;
                }
                Integer count = keys.get(spec.key);
                keys.put(spec.key, Integer.valueOf(count == null ? 1 : count.intValue() + 1));
            }
        }
        for (Map.Entry<String, Integer> entry : keys.entrySet()) {
            if (entry.getValue().intValue() > 1) {
                report.add("duplicate engine key: " + entry.getKey()
                        + " (" + entry.getValue() + " specs)");
            }
        }
        if (!GuiModeOptions.groups().isEmpty()) {
            options.show(GuiModeOptions.groups().get(0).title);
        }
        return report;
    }

    List<String> selfCheck() {
        List<String> failures = new ArrayList<String>();
        int reachableGroups = 0;
        if (tree.getRoot() != null) {
            for (TreeItem<String> item : tree.getRoot().getChildren()) {
                reachableGroups += item.getChildren().size();
            }
        }
        if (reachableGroups < GuiModeOptions.groups().size()) {
            failures.add("feature groups missing: " + reachableGroups + " reachable");
        }
        if (tree.getSelectionModel().getSelectedItem() == null) {
            failures.add("no group selected after build");
        }
        if (options.currentGroup() == null) {
            failures.add("options view has no group");
        }
        
        if (inputField.getText().isEmpty() && outputField.getText().isEmpty()
                && inputField.getPromptText() == null) {
            failures.add("target fields are not initialised");
        }
        if (protectButton.getStyleClass().contains("ux-fusion") == false) {
            failures.add("protect button lost its fusion style class");
        }
        if (stage.getStyle() != javafx.stage.StageStyle.UNDECORATED
                && stage.getStyle() != javafx.stage.StageStyle.TRANSPARENT) {
            failures.add("window is not self-drawn (stage style " + stage.getStyle() + ")");
        }
        if (!stage.isShowing()) {
            failures.add("stage is not showing");
        }
        String aboutText = textOf(AboutDialog.build(model.jarPath));
        if (!aboutText.contains("bytecode protection suite")) {
            failures.add("About window does not introduce the product");
        }
        if (!aboutText.contains("PROTECTION LAYERS")) {
            failures.add("About window lists no protection layers");
        }
        return failures;
    }
}
