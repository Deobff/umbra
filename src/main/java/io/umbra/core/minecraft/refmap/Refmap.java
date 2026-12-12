package io.umbra.core.minecraft.refmap;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

public final class Refmap {

    public static final Refmap EMPTY = new Refmap(
            Collections.<String, Map<String, String>>emptyMap(),
            Collections.<String, String>emptyMap(),
            Collections.<String>emptyList());

    private final Map<String, Map<String, String>> members;
    private final Map<String, String> classAliases;
    private final List<String> files;
    private final int memberCount;

    public Refmap(Map<String, Map<String, String>> members,
                  Map<String, String> classAliases,
                  List<String> files) {
        Map<String, Map<String, String>> owners = new LinkedHashMap<String, Map<String, String>>();
        int entries = 0;
        if (members != null) {
            for (Map.Entry<String, Map<String, String>> owner : members.entrySet()) {
                String ownerName = normalizeClassName(owner.getKey());
                Map<String, String> table = owner.getValue();
                if (ownerName == null || table == null || table.isEmpty()) {
                    continue;
                }
                Map<String, String> target = owners.get(ownerName);
                if (target == null) {
                    target = new LinkedHashMap<String, String>();
                    owners.put(ownerName, target);
                }
                for (Map.Entry<String, String> entry : table.entrySet()) {
                    String key = entry.getKey() == null ? null : entry.getKey().trim();
                    String value = sanitizeMemberName(entry.getValue());
                    if (key == null || key.isEmpty() || value == null || key.charAt(0) == '<') {
                        continue;
                    }
                    if (target.put(key, value) == null) {
                        entries++;
                    }
                }
            }
        }
        Map<String, String> aliases = new LinkedHashMap<String, String>();
        if (classAliases != null) {
            for (Map.Entry<String, String> alias : classAliases.entrySet()) {
                String from = normalizeClassName(alias.getKey());
                String to = normalizeClassName(alias.getValue());
                if (from == null || to == null || from.equals(to)) {
                    continue;
                }
                aliases.put(from, to);
            }
        }
        List<String> normalizedFiles = new ArrayList<String>();
        if (files != null) {
            for (String file : files) {
                if (file != null && !file.trim().isEmpty() && !normalizedFiles.contains(file.trim())) {
                    normalizedFiles.add(file.trim());
                }
            }
        }
        Collections.sort(normalizedFiles);
        this.members = Collections.unmodifiableMap(owners);
        this.classAliases = Collections.unmodifiableMap(aliases);
        this.files = Collections.unmodifiableList(normalizedFiles);
        this.memberCount = entries;
    }

    public boolean isEmpty() {
        return members.isEmpty() && classAliases.isEmpty() && files.isEmpty();
    }

    public int memberCount() {
        return memberCount;
    }

    public int ownerCount() {
        return members.size();
    }

    public List<String> files() {
        return files;
    }

    public boolean hasOwner(String owner) {
        String ownerName = normalizeClassName(owner);
        return ownerName != null && members.containsKey(ownerName);
    }

    public List<String> ownersFor(String owner) {
        String ownerName = normalizeClassName(owner);
        if (ownerName == null) {
            return Collections.emptyList();
        }
        List<String> out = new ArrayList<String>(1);
        out.add(ownerName);
        String alias = classAliases.get(ownerName);
        if (alias != null && !alias.equals(ownerName)) {
            out.add(alias);
        }
        return out;
    }

    public List<String> productionNames(String owner, String name, String desc) {
        if (owner == null || name == null || name.isEmpty() || members.isEmpty()) {
            return Collections.emptyList();
        }
        String ownerName = normalizeClassName(owner);
        Map<String, String> table = ownerName == null ? null : members.get(ownerName);
        if (table == null) {
            return Collections.emptyList();
        }
        LinkedHashSet<String> out = new LinkedHashSet<String>();
        for (Map.Entry<String, String> entry : table.entrySet()) {
            String key = entry.getKey();
            if (!key.startsWith(name)) {
                continue;
            }
            String tail = key.substring(name.length());
            if (!tail.isEmpty() && tail.charAt(0) != '(' && tail.charAt(0) != ' ') {
                continue;
            }
            if (!tail.isEmpty() && desc != null && !tail.trim().equals(desc)) {
                continue;
            }
            out.add(entry.getValue());
        }
        return new ArrayList<String>(out);
    }

    public String describe() {
        return memberCount + " member mapping(s) for " + members.size()
                + " class(es) in " + files.size() + " refmap file(s)";
    }

    public String classAlias(String owner) {
        String ownerName = normalizeClassName(owner);
        return ownerName == null ? null : classAliases.get(ownerName);
    }

    private static String normalizeClassName(String raw) {
        if (raw == null) {
            return null;
        }
        String name = raw.trim();
        if (name.isEmpty()) {
            return null;
        }
        if (name.length() > 2 && name.charAt(0) == 'L' && name.charAt(name.length() - 1) == ';') {
            name = name.substring(1, name.length() - 1);
        }
        name = name.replace('.', '/');
        if (name.isEmpty() || name.indexOf(';') >= 0 || name.indexOf('(') >= 0) {
            return null;
        }
        return name;
    }

    private static String sanitizeMemberName(Object raw) {
        if (raw == null) {
            return null;
        }
        return sanitizeMemberName(raw instanceof String ? (String) raw : null);
    }

    private static String sanitizeMemberName(String raw) {
        if (raw == null) {
            return null;
        }
        String value = raw.trim();
        if (value.isEmpty()) {
            return null;
        }
        int space = value.indexOf(' ');
        if (space > 0) {
            value = value.substring(0, space).trim();
        }
        int paren = value.indexOf('(');
        if (paren > 0) {
            value = value.substring(0, paren).trim();
        }
        if (value.isEmpty() || value.charAt(0) == '<') {
            return null;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (!Character.isJavaIdentifierPart(c) || c == '/') {
                return null;
            }
        }
        return value;
    }
}
