package io.umbra.core.jni;

import java.util.Random;

public final class UmpVmCode {

    private UmpVmCode() {
    }

    public static String source(long seed) {
        Random random = new Random(seed ^ 0x1D8E4E27C47D124FL);
        long c1 = random.nextLong();
        long c2 = random.nextLong() | 1L;
        long c3 = random.nextLong();
        int rotate = 7 + random.nextInt(19);
        java.io.ByteArrayOutputStream code = new java.io.ByteArrayOutputStream();
        code.write(2);
        code.write(0);
        code.write(1);
        writeLong(code, c1);
        code.write(3);
        code.write(1);
        writeLong(code, c2);
        code.write(4);
        code.write(1);
        writeLong(code, c3);
        code.write(5);
        code.write(6);
        code.write(rotate);
        code.write(7);
        byte[] program = code.toByteArray();
        long expected = ((seed ^ c1) * c2) + c3;
        expected = Long.rotateLeft(expected, rotate);
        StringBuilder out = new StringBuilder(4096);
        out.append("typedef long long ump_vm_i64;\n");
        out.append("typedef unsigned char ump_vm_u8;\n");
        out.append("static ump_vm_i64 ump_vm_rotl(ump_vm_i64 value, int count) { return (ump_vm_i64)(((unsigned long long)value << count) | ((unsigned long long)value >> (64 - count))); }\n");
        out.append("static ump_vm_i64 ump_vm_exec(const ump_vm_u8* code, int size, ump_vm_i64 seed) {\n");
        out.append("    ump_vm_i64 stack[32]; ump_vm_i64 local[8]; int sp = 0; int ip = 0; int steps = 0;\n");
        out.append("    local[0] = seed;\n");
        out.append("    while (ip < size && steps++ < 512) {\n");
        out.append("        int op = code[ip++];\n");
        out.append("        if (op == 1) { ump_vm_i64 value = 0; int i; for (i = 0; i < 8; i++) value |= ((ump_vm_i64)code[ip + i]) << (8 * i); ip += 8; stack[sp++] = value; }\n");
        out.append("        else if (op == 2) { stack[sp++] = local[code[ip++]]; }\n");
        out.append("        else if (op == 3) { stack[sp - 2] = stack[sp - 2] ^ stack[sp - 1]; sp--; }\n");
        out.append("        else if (op == 4) { stack[sp - 2] = stack[sp - 2] * stack[sp - 1]; sp--; }\n");
        out.append("        else if (op == 5) { stack[sp - 2] = stack[sp - 2] + stack[sp - 1]; sp--; }\n");
        out.append("        else if (op == 6) { int count = code[ip++]; stack[sp - 1] = ump_vm_rotl(stack[sp - 1], count); }\n");
        out.append("        else if (op == 7) { break; }\n");
        out.append("        else { return 0; }\n");
        out.append("        if (sp < 0 || sp > 32) return 0;\n");
        out.append("    }\n");
        out.append("    return sp > 0 ? stack[sp - 1] : 0;\n");
        out.append("}\n");
        out.append("static const ump_vm_u8 ump_vm_code[] = {");
        for (int i = 0; i < program.length; i++) {
            if (i > 0) out.append(',');
            out.append(program[i] & 0xFF);
        }
        out.append("};\n");
        out.append("static int ump_vm_selfcheck(ump_vm_i64 seed) {\n");
        out.append("    ump_vm_i64 value = ump_vm_exec(ump_vm_code, (int)sizeof(ump_vm_code), seed);\n");
        out.append("    return value == ").append(expected).append("LL ? 1 : 0;\n");
        out.append("}\n");
        return out.toString();
    }

    private static void writeLong(java.io.ByteArrayOutputStream out, long value) {
        for (int i = 0; i < 8; i++) {
            out.write((int) ((value >>> (i * 8)) & 0xFF));
        }
    }
}
