package com.aegisj.annotations;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/** Mark a method for bytecode virtualization by module F. */
@Retention(RetentionPolicy.CLASS)
@Target(ElementType.METHOD)
public @interface Virtualize {
}
