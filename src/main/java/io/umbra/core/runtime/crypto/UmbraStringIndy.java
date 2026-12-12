package io.umbra.core.runtime.crypto;

import java.lang.invoke.CallSite;
import java.lang.invoke.ConstantCallSite;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;

public final class UmbraStringIndy {

    private UmbraStringIndy() {
    }

    public static CallSite bootstrapString(MethodHandles.Lookup caller, String name, MethodType type,
                                           String packed, String classKeySpec, long siteSeed,
                                           int siteId) throws Throwable {
        String classKeyBase64 = null;
        if (classKeySpec != null && classKeySpec.length() > 0) {

            MethodHandle getter = caller.findStaticGetter(caller.lookupClass(), classKeySpec,
                    String.class);
            classKeyBase64 = (String) getter.invoke();
        }

        String value = UmbraStringCipher.decode(packed, classKeyBase64, siteSeed, siteId);
        MethodHandle constant = MethodHandles.constant(String.class, value);
        return new ConstantCallSite(constant.asType(type));
    }
}
