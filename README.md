<div align="center">

<img src="assets/banner-mark.svg" alt="Umbra — A formidable Java native obfuscator" width="100%">

# Umbra

**A formidable Java native obfuscator**

[![Java](https://img.shields.io/badge/Java-8%2B-0ea5e9?style=flat-square)](#requirements)
[![ASM](https://img.shields.io/badge/ASM-9.11-8b5cf6?style=flat-square)](#requirements)
[![License](https://img.shields.io/badge/License-MIT-64748b?style=flat-square)](LICENSE)
[![GUI](https://img.shields.io/badge/GUI-JavaFX-10b981?style=flat-square)](#desktop-gui)
[![Version](https://img.shields.io/badge/version-3.4.2-e30613?style=flat-square)](https://github.com/Deobff/umbra/releases/latest)

<a href="https://t.me/Umbramgo"><img src="assets/telegram.svg" alt="Telegram" width="18" height="18" align="absmiddle"> <strong>Telegram group</strong> · t.me/Umbramgo</a>

[Download latest release](https://github.com/Deobff/umbra/releases/latest) ·
[Quick start](#quick-start) ·
[Protection layers](#protection-layers) ·
[Samples](#samples) ·
[Pricing](#pricing)

</div>

---

## What is Umbra?

Umbra is a Java 8 bytecode protection engine. It combines several layers instead
of relying on a single trick: names are rewritten, constants are encrypted,
control flow is restructured, references are hidden, and eligible method bodies
run inside a custom stack or register VM.

For delivery, Umbra can bind the output to a class-level HMAC check, encrypt the
archive behind a native-gated loader, compile a native guard/key bridge, or
package a native image. Each layer is optional because every layer has a
compatibility and performance cost.

No JNI or C knowledge is required for pure Java protection. Native key, native
guard and native-image packing are separate opt-in layers with their own
toolchain requirements.

## Before / after

Before:

```java
public class App {
    public static void main(String[] args) {
        System.out.println("Hello, world!");
    }
}
```

After:

```java
public final class a {
    public static void main(String[] x) {
        k0.b(0x5f3a, x);
    }
}
```

Conceptual shape. The actual output depends on the preset and enabled layers;
VM-ineligible methods remain ordinary bytecode.

## Protection layers

| Layer | What it does |
|---|---|
| Names | Class, method, field and package renaming with keep rules and stable mappings |
| Data | String encryption, polymorphic decoders, integer/constant encryption, lazy caches |
| Control flow | Block reordering, flattening, opaque predicates, MBA, switch dispatch, exception flow |
| Execution | Stack VM2 and register VM for eligible methods, with per-build payloads and integrity checks |
| Anti-analysis | anti-debug, native guard, class/method HMAC, archive integrity, native-gated class verification |
| Analysis pollution | Decoy methods, fake APIs, poison string tables and unreachable switch methods |
| Nocturne | Keyed method shadows, decoy shadows, body padding and runtime selector mixing |
| Delivery | Class encryption, page guard and native-image packing |

## Requirements

- 64-bit JDK 8 or newer.
- For the GUI: JDK 8 with JavaFX.
- For native key/guard: Zig, or gcc/clang, plus JDK JNI headers.
- For native-image packing: GraalVM or Liberica NIK.

Download links:

| Dependency | Link |
|---|---|
| JDK | [Adoptium](https://adoptium.net/) / [Zulu](https://www.azul.com/downloads/) |
| JavaFX | [OpenJFX](https://openjfx.io/) |
| Zig | [ziglang.org/download](https://ziglang.org/download/) |
| gcc / clang | [MSYS2](https://www.msys2.org/) / [LLVM releases](https://github.com/llvm/llvm-project/releases) |
| JNI headers | Inside the JDK: `include/` and `include/win32/` |
| GraalVM / Liberica NIK | [GraalVM](https://www.graalvm.org/downloads/) / [Liberica NIK](https://bell-sw.com/pages/downloads/native-image-kit/) |

## Quick start

```cmd
java -jar dist/umbra.jar protect app.jar
java -jar app-protected.jar
```

Choose a preset:

```cmd
java -jar dist/umbra.jar protect app.jar --preset balanced
java -jar dist/umbra.jar protect app.jar --preset maximum
```

Verify the output:

```cmd
java -jar dist/umbra.jar -i app.jar -o out.jar --verify
```

YAML configuration:

```yaml
input: app.jar
output: app-protected.jar
preset: maximum
keep:
  - com.example.api.**
options:
  stringObf: true
  flowObf: true
  vm2.enabled: true
```

## Samples

| Name | Original | Umbra | Info |
|---|---|---|---|
| HelloWorld | [Download](assets/samples/HelloWorld.jar) | [Download](assets/samples/HelloWorld-ultimate.jar) | Maximum, aggressive flow, switch dispatch, antiLLM pollution, Nocturne shadows and native-gated encryption |
| HelloWorld class hash | [Download](assets/samples/HelloWorld.jar) | [Download](assets/samples/HelloWorld-max-hash.jar) | Maximum Java layers with class/method HMAC, without archive encryption |

## Pricing

Umbra does not have a public price list yet. We have not finished pricing
research, and no price, tier or checkout is final. Pricing may be introduced in
the future. Nothing in this repository is a quote or an offer.

If you are interested, contact:

**airholygod@yeah.net**


## Build from source

```cmd
build.cmd
```

The build writes the CLI and GUI artifacts under `dist/`.

## Desktop GUI

The JavaFX console shares the same configuration keys as the CLI. Start it with:

```cmd
Umbra.cmd
```

<div align="center">
<sub>By Hyu · MIT License</sub>
</div>
