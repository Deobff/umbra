package io.umbra.core.minecraft.mixin;

public final class MixinMemberRef {

    private final String owner;
    private final String name;
    private final String desc;

    public MixinMemberRef(String owner, String name, String desc) {
        this.owner = owner;
        this.name = name;
        this.desc = desc;
    }

    public String owner() {
        return owner;
    }

    public String name() {
        return name;
    }

    public String desc() {
        return desc;
    }

    public boolean hasOwner() {
        return owner != null && !owner.isEmpty();
    }

    @Override
    public String toString() {
        return (owner == null ? "" : owner + ";") + name + (desc == null ? "" : desc);
    }
}
