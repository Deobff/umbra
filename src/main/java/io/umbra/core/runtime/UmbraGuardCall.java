package io.umbra.core.runtime;

import java.lang.invoke.CallSite;
import java.lang.invoke.ConstantCallSite;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;

public final class UmbraGuardCall {

    private UmbraGuardCall() {
    }

    public static CallSite bootstrap(MethodHandles.Lookup caller, String name, MethodType type,
                                     String owner) throws Throwable {
        Class<?> target = Class.forName(owner.replace('/', '.'), false,
                caller.lookupClass().getClassLoader());
        MethodHandle handle = caller.findStatic(target, name, type);
        return new ConstantCallSite(handle);
    }
}
