package com.aegisj.core;

import java.util.List;
import java.util.Random;

/** Name generators used by module A (renamer) and by injected helper factories. */
public final class Names {
    private static final String ALPHA = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String IDENT = ALPHA + "_$0123456789";
    /** Unicode confusables: Cyrillic/Greek glyphs visually identical to ASCII letters. */
    private static final String[] CONFUSABLES = {
            "А", "В", "Е", "К", "М", "Н", "О", "Р", "С", "Т", "Х", "а", "е", "о", "р", "с", "х", "у",
            "Ι", "Ν", "Ο", "Ρ", "Τ", "Χ", " Α", "ο", "Ρ"
    };
    private static final List<String> DICTIONARY = List.of(
            "amber", "basalt", "cobalt", "delta", "ember", "falcon", "granite", "harbor",
            "indigo", "jasper", "kernel", "lumen", "marble", "nebula", "onyx", "prism",
            "quartz", "raven", "sable", "topaz", "umber", "velvet", "willow", "xenon"
    );

    private Names() {
    }

    public static String shortName(Random r, int length) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < length; i++) {
            String src = i == 0 ? ALPHA : IDENT;
            sb.append(src.charAt(r.nextInt(src.length())));
        }
        return sb.toString();
    }

    public static String homoglyph(Random r, int length) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < length; i++) {
            if (i > 0 && r.nextInt(3) == 0) {
                sb.append(CONFUSABLES[r.nextInt(CONFUSABLES.length)].strip());
            } else {
                sb.append(ALPHA.charAt(r.nextInt(ALPHA.length())));
            }
        }
        return sb.toString();
    }

    public static String dictionaryName(Random r) {
        return DICTIONARY.get(r.nextInt(DICTIONARY.size())) + shortName(r, 2);
    }

    /** Name that is valid but looks like a compiler-generated lambda helper. */
    public static String syntheticLambdaName(Random r, int index) {
        return "lambda$" + shortName(r, 4) + "$" + index;
    }
}
