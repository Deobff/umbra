package io.umbra.core.pass.impl.flowints;

import io.umbra.core.flow.MethodFlowAnalyzer;

import java.util.List;
import java.util.Random;

public final class FlowStatePlan {

    public static final int MODE_NONE = 0;

    public static final int MODE_SEED = 1;

    public static final int MODE_ADVANCE = 2;

    public static final int MODE_RESEED = 3;

    public static final int MODE_SKIP = 4;

    private final int[] state;
    private final int[] mode;
    private final int[] incoming;
    private final int states;
    private final int seeds;
    private final int advances;
    private final int merges;
    private final int joins;
    private final boolean[] empty;

    private FlowStatePlan(int[] state, int[] mode, int[] incoming, int states, int seeds,
                          int advances, int merges, int joins, boolean[] empty) {
        this.empty = empty;
        this.state = state;
        this.mode = mode;
        this.incoming = incoming;
        this.states = states;
        this.seeds = seeds;
        this.advances = advances;
        this.merges = merges;
        this.joins = joins;
    }

    public int size() {
        return state.length;
    }

    public int state(int block) {
        return state[block];
    }

    public int mode(int block) {
        return mode[block];
    }

    public int incoming(int block) {
        return incoming[block];
    }

    public int states() {
        return states;
    }

    public int seeds() {
        return seeds;
    }

    public int advances() {
        return advances;
    }

    public int merges() {
        return merges;
    }

    public int joins() {
        return joins;
    }

    public boolean isEmpty(int block) {
        return block >= 0 && block < empty.length && empty[block];
    }

    public static FlowStatePlan create(MethodFlowAnalyzer flow, Random random, int inheritPercent) {
        int count = flow.blockCount();
        int[] state = new int[count];
        int[] mode = new int[count];
        int[] incoming = new int[count];
        boolean[] assigned = new boolean[count];
        boolean[] exceptionEntry = new boolean[count];

        List<MethodFlowAnalyzer.Block> blocks = flow.blocks();
        for (int i = 0; i < count; i++) {
            MethodFlowAnalyzer.Block block = blocks.get(i);
            if (block.isHandlerEntry()) {
                exceptionEntry[block.index()] = true;
            }
            List<MethodFlowAnalyzer.Block> handlers = block.handlers();
            for (int h = 0; h < handlers.size(); h++) {
                MethodFlowAnalyzer.Block handler = handlers.get(h);
                if (handler != null) {
                    exceptionEntry[handler.index()] = true;
                }
            }
        }

        boolean[] empty = new boolean[count];
        for (int i = 0; i < count; i++) {
            empty[i] = !hasRealInstruction(blocks, blocks.get(i));
        }

        int[][] rawPreds = new int[count][];
        for (int i = 0; i < count; i++) {
            MethodFlowAnalyzer.Block block = blocks.get(i);
            List<MethodFlowAnalyzer.Block> preds = block.predecessors();
            int[] buffer = new int[preds.size()];
            int used = 0;
            for (int p = 0; p < preds.size(); p++) {
                MethodFlowAnalyzer.Block pred = preds.get(p);
                if (pred == null) {
                    continue;
                }
                if (containsIdentity(pred.handlers(), block)) {
                    continue;
                }
                buffer[used++] = pred.index();
            }
            if (used == buffer.length) {
                rawPreds[i] = buffer;
            } else {
                int[] trimmed = new int[used];
                System.arraycopy(buffer, 0, trimmed, 0, used);
                rawPreds[i] = trimmed;
            }
        }

        int[][] normalPreds = new int[count][];
        for (int i = 0; i < count; i++) {
            normalPreds[i] = resolvePreds(rawPreds, empty, count, i);
        }

        int states = 0;
        int seeds = 0;
        int advances = 0;
        int merges = 0;
        int joins = 0;

        MethodFlowAnalyzer.Block entry = flow.entry();
        List<MethodFlowAnalyzer.Block> order = flow.reversePostOrder();
        for (int i = 0; i < order.size(); i++) {
            MethodFlowAnalyzer.Block block = order.get(i);
            int index = block.index();
            int[] preds = normalPreds[index];
            int first = 0;
            int reachable = 0;
            boolean haveFirst = false;
            boolean differ = false;
            boolean unknown = false;
            for (int p = 0; p < preds.length; p++) {
                MethodFlowAnalyzer.Block pred = blocks.get(preds[p]);
                if (!pred.isReachable()) {
                    continue;
                }
                reachable++;
                if (!assigned[pred.index()]) {
                    unknown = true;
                    continue;
                }
                int value = state[pred.index()];
                if (!haveFirst) {
                    first = value;
                    haveFirst = true;
                } else if (value != first) {
                    differ = true;
                }
            }
            if (reachable >= 2) {
                joins++;
            }
            if (empty[index]) {
                state[index] = haveFirst ? first : 0;
                mode[index] = MODE_NONE;
                assigned[index] = true;
            } else if (block == entry || exceptionEntry[index] || block.isHandlerEntry()
                    || reachable == 0) {
                state[index] = random.nextInt();
                mode[index] = MODE_SEED;
                seeds++;
                states++;
                assigned[index] = true;
            } else if (unknown || differ) {
                state[index] = random.nextInt();
                mode[index] = MODE_RESEED;
                merges++;
                states++;
                assigned[index] = true;
            } else {
                int roll = random.nextInt(100);
                if (roll < inheritPercent) {
                    state[index] = first;
                    mode[index] = MODE_NONE;
                } else {
                    int fresh = random.nextInt();
                    if (fresh == first) {
                        fresh = ~fresh;
                    }
                    state[index] = fresh;
                    mode[index] = MODE_ADVANCE;
                    incoming[index] = first;
                    advances++;
                    states++;
                }
                assigned[index] = true;
            }
        }

        for (int i = 0; i < count; i++) {
            if (assigned[i]) {
                continue;
            }
            mode[i] = MODE_SKIP;
            state[i] = 0;
        }

        return new FlowStatePlan(state, mode, incoming, states, seeds, advances, merges, joins,
                empty);
    }

    private static boolean hasRealInstruction(List<MethodFlowAnalyzer.Block> blocks,
                                              MethodFlowAnalyzer.Block block) {
        int next = block.index() + 1;
        org.objectweb.asm.tree.AbstractInsnNode stop =
                next < blocks.size() ? blocks.get(next).startInsn() : null;
        for (org.objectweb.asm.tree.AbstractInsnNode cursor = block.startInsn();
             cursor != null && cursor != stop; cursor = cursor.getNext()) {
            if (cursor.getOpcode() >= 0) {
                return true;
            }
        }
        return false;
    }

    private static int[] resolvePreds(int[][] rawPreds, boolean[] empty, int count, int index) {
        java.util.LinkedHashSet<Integer> out = new java.util.LinkedHashSet<Integer>();
        boolean[] guard = new boolean[count];
        for (int p = 0; p < rawPreds[index].length; p++) {
            resolve(rawPreds[index][p], rawPreds, empty, out, guard);
        }
        int[] result = new int[out.size()];
        int cursor = 0;
        for (Integer value : out) {
            result[cursor++] = value.intValue();
        }
        return result;
    }

    private static void resolve(int pred, int[][] rawPreds, boolean[] empty,
                                java.util.LinkedHashSet<Integer> out, boolean[] guard) {
        if (pred < 0 || pred >= empty.length || guard[pred]) {
            return;
        }
        if (!empty[pred]) {
            out.add(Integer.valueOf(pred));
            return;
        }
        guard[pred] = true;
        for (int p = 0; p < rawPreds[pred].length; p++) {
            resolve(rawPreds[pred][p], rawPreds, empty, out, guard);
        }
        guard[pred] = false;
    }

    private static boolean containsIdentity(List<MethodFlowAnalyzer.Block> list,
                                            MethodFlowAnalyzer.Block wanted) {
        for (int i = 0; i < list.size(); i++) {
            if (list.get(i) == wanted) {
                return true;
            }
        }
        return false;
    }

    public String summary() {
        return "states=" + states + " seeds=" + seeds + " advances=" + advances
                + " joins=" + joins + " reseeds=" + merges;
    }
}
