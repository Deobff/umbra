package io.umbra.core.jni.payload;

import java.util.Arrays;

abstract class LiteralModel {

    final short[] probs = new short[768];

    final void reset() {
        Arrays.fill(this.probs, (short) 1024);
    }
}
