package com.aegisj.patchemit;

import com.aegisj.core.PassContext;

import java.util.List;

/**
 * One family of adversarial patch emitters. Each id in {@link #ids()} must produce real bytecode
 * (classes and, where relevant, resources) in {@code ctx.workspace} when {@link #emit} is called.
 */
public interface PatchEmitter {

    /** Catalogue ids implemented by this emitter. */
    List<String> ids();

    /** Emit the shape for one id into the real workspace. */
    void emit(String id, PassContext ctx);
}
