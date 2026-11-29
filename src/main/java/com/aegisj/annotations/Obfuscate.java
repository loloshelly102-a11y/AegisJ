package com.aegisj.annotations;

import com.aegisj.core.Profile;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/** Opt a type or method into obfuscation with a specific protection profile. */
@Retention(RetentionPolicy.CLASS)
@Target({ElementType.TYPE, ElementType.METHOD})
public @interface Obfuscate {
    Profile profile() default Profile.HARD;
}
