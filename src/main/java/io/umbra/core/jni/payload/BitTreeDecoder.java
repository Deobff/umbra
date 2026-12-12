package io.umbra.core.jni.payload;

final class BitTreeDecoder extends LiteralModel {

    final DistanceDecoder parent;

    BitTreeDecoder(DistanceDecoder parent) {
        this.parent = parent;
    }
}
