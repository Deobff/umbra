package io.umbra.core.runtime.reg;

public final class RegisterVmRuntime {

    public static final int HALT = 0;
    public static final int MOVI = 1;
    public static final int MOV = 2;
    public static final int ADD = 3;
    public static final int SUB = 4;
    public static final int MUL = 5;
    public static final int PRINT_STR = 6;
    public static final int PRINT_INT = 7;
    public static final int JMP = 8;
    public static final int JZ = 9;
    public static final int JNZ = 10;
    public static final int IFCMP = 11;
    public static final int RET_INT = 12;
    public static final int LOAD = 13;
    public static final int STORE = 14;
    public static final int NEWARRAY = 15;
    public static final int IALOAD = 16;
    public static final int IASTORE = 17;
    public static final int ARRAYLENGTH = 18;
    public static final int LOAD_REF = 19;
    public static final int STORE_REF = 20;
    public static final int HONEY_PRINT = 21;
    public static final int HONEY_LOOP = 22;
    public static final int JUNK = 23;
    public static final int ADD_V2 = 24;
    public static final int ADD_V3 = 25;
    public static final int SUB_V2 = 26;
    public static final int SUB_V3 = 27;
    public static final int FAKE_XOR = 30;
    public static final int FAKE_ADD = 31;
    public static final int FAKE_SUB = 32;
    public static final int FAKE_MOV = 33;
    public static final int FAKE_PRINT = 34;
    public static final int FAKE_JMP = 35;
    public static final int FAKE_HALT = 36;
    public static final int FAKE_LOOP = 37;
    public static final int JUNK2 = 38;
    public static final int JUNK3 = 39;

    private static final int EQ = 0;
    private static final int NE = 1;
    private static final int LT = 2;
    private static final int GE = 3;
    private static final int GT = 4;
    private static final int LE = 5;

    private RegisterVmRuntime() {
    }

    public static void checkEnv(int expected) {
        if (expected == 0) return;
        String value = System.getenv("UMBRA_ENV");
        if (value == null || value.hashCode() != expected) {
            throw new IllegalStateException("environment binding");
        }
    }

    public static Object run(int[] code, Object[] locals, Object[] constants) {
        return run(code, locals, constants, 0);
    }

    public static Object run(int[] code, Object[] locals, Object[] constants, int expected) {
        if (expected != 0 && payloadHash(code, constants) != expected) {
            System.out.println("protected");
            return null;
        }
        int[] r = new int[64];
        Object[] refs = new Object[64];
        int pc = 0;
        int limit = code.length;
        while (pc >= 0 && pc < limit) {
            int op = code[pc++];
            switch (op) {
                case HALT:
                    return null;
                case MOVI:
                    r[code[pc++]] = code[pc++];
                    break;
                case MOV:
                    r[code[pc++]] = r[code[pc++]];
                    break;
                case ADD:
                    r[code[pc]] = r[code[pc + 1]] + r[code[pc + 2]];
                    pc += 3;
                    break;
                case ADD_V2:
                    r[code[pc]] = r[code[pc + 1]] - (-r[code[pc + 2]]);
                    pc += 3;
                    break;
                case ADD_V3:
                    r[code[pc]] = (r[code[pc + 1]] ^ r[code[pc + 2]])
                            + 2 * (r[code[pc + 1]] & r[code[pc + 2]]);
                    pc += 3;
                    break;
                case SUB_V2:
                    r[code[pc]] = r[code[pc + 1]] + (~r[code[pc + 2]]) + 1;
                    pc += 3;
                    break;
                case SUB_V3:
                    r[code[pc]] = r[code[pc + 1]] + (-r[code[pc + 2]]);
                    pc += 3;
                    break;
                case FAKE_XOR:
                    r[code[pc]] = r[code[pc + 1]] ^ r[code[pc + 2]];
                    pc += 3;
                    break;
                case FAKE_ADD:
                    r[code[pc]] = r[code[pc + 1]] - (-r[code[pc + 2]]);
                    pc += 3;
                    break;
                case FAKE_SUB:
                    r[code[pc]] = r[code[pc + 1]] + (~r[code[pc + 2]]) + 1;
                    pc += 3;
                    break;
                case FAKE_MOV:
                    r[code[pc++]] = r[code[pc++]];
                    break;
                case FAKE_PRINT:
                    System.out.println("protected");
                    break;
                case FAKE_JMP:
                    pc = code[pc];
                    break;
                case FAKE_HALT:
                    return null;
                case FAKE_LOOP:
                    break;
                case JUNK2:
                    r[code[pc++]] = ((int) (System.nanoTime()
                            ^ System.identityHashCode(RegisterVmRuntime.class))) | 1;
                    break;
                case JUNK3:
                    r[code[pc++]] = ((int) System.nanoTime()
                            ^ Thread.currentThread().getStackTrace().length) | 1;
                    break;
                case SUB:
                    r[code[pc]] = r[code[pc + 1]] - r[code[pc + 2]];
                    pc += 3;
                    break;
                case MUL:
                    r[code[pc]] = r[code[pc + 1]] * r[code[pc + 2]];
                    pc += 3;
                    break;
                case PRINT_STR:
                    System.out.println((String) constants[code[pc++]]);
                    break;
                case PRINT_INT:
                    System.out.println(r[code[pc++]]);
                    break;
                case JMP:
                    pc = code[pc];
                    break;
                case JZ:
                    if (r[code[pc]] == 0) pc = code[pc + 1];
                    else pc += 2;
                    break;
                case JNZ:
                    if (r[code[pc]] != 0) pc = code[pc + 1];
                    else pc += 2;
                    break;
                case IFCMP: {
                    int cmp = code[pc++];
                    int a = r[code[pc++]];
                    int b = r[code[pc++]];
                    int target = code[pc++];
                    boolean taken;
                    switch (cmp) {
                        case EQ: taken = a == b; break;
                        case NE: taken = a != b; break;
                        case LT: taken = a < b; break;
                        case GE: taken = a >= b; break;
                        case GT: taken = a > b; break;
                        case LE: taken = a <= b; break;
                        default: throw new IllegalStateException("reg cmp");
                    }
                    if (taken) pc = target;
                    break;
                }
                case RET_INT:
                    return Integer.valueOf(r[code[pc]]);
                case LOAD:
                    r[code[pc++]] = toInt(locals[code[pc++]]);
                    break;
                case STORE:
                    locals[code[pc++]] = Integer.valueOf(r[code[pc++]]);
                    break;
                case NEWARRAY:
                    refs[code[pc++]] = new int[r[code[pc++]]];
                    break;
                case IALOAD: {
                    int dst = code[pc++];
                    int[] array = (int[]) refs[code[pc++]];
                    r[dst] = array[r[code[pc++]]];
                    break;
                }
                case IASTORE: {
                    int[] array = (int[]) refs[code[pc++]];
                    int index = r[code[pc++]];
                    array[index] = r[code[pc++]];
                    break;
                }
                case ARRAYLENGTH:
                    r[code[pc++]] = ((int[]) refs[code[pc++]]).length;
                    break;
                case LOAD_REF:
                    refs[code[pc++]] = locals[code[pc++]];
                    break;
                case STORE_REF:
                    locals[code[pc++]] = refs[code[pc++]];
                    break;
                case HONEY_PRINT:
                    System.out.println("protected");
                    break;
                case HONEY_LOOP:
                    break;
                case JUNK:
                    r[code[pc++]] = ((int) (System.nanoTime()
                            ^ Thread.currentThread().getId())) | 1;
                    break;
                default:
                    throw new IllegalStateException("reg opcode " + op);
            }
        }
        throw new IllegalStateException("reg pc");
    }

    public static int payloadHash(int[] code, Object[] constants) {
        int hash = 1;
        for (int i = 0; i < code.length; i++) hash = 31 * hash + code[i];
        for (int i = 0; i < constants.length; i++) {
            Object value = constants[i];
            hash = 31 * hash + (value == null ? 0 : value.hashCode());
        }
        return hash ^ 0x5F3759DF;
    }

    private static int toInt(Object value) {
        return value instanceof Number ? ((Number) value).intValue() : 0;
    }
}
