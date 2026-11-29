package com.aegisj.patches;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Machine-readable catalogue of every concrete adversarial patch encoded in AegisJ.
 *
 * <p>The entries mirror {@code plan.md} Part 3 (sections 3.1-3.4) one-for-one: each records the
 * exact adversary pass class, its bytecode detection signature, the specific countermeasure,
 * and the plan section that justifies it. The catalogue is data only — the actual bytecode
 * changes live in the corresponding {@code com.aegisj.module.*} passes.</p>
 */
public final class PatchCatalog {

    private static VendorPatch p(String id, String vendor, String targetPass,
                                 String detectionSignature, String mitigation, String planSection) {
        return new VendorPatch(id, vendor, targetPass, detectionSignature, mitigation, planSection);
    }

    /**
     * Raw research entries, in plan order. Status (emitter / blocker) is attached in {@link #ALL}
     * so the entry text stays a one-for-one mirror of {@code plan.md} Part 3.
     */
    private static final List<VendorPatch> RAW = List.of(
            // ---------------------------------------------------------------
            // 3.1 Diobf / Skidfuscator / Branchlock / GuardProtector / SB27 /
            //     HP888 / UnknownObf1 / sandbox ZKM
            // ---------------------------------------------------------------
            p("C1", "Skidfuscator", "skidfuscator.SkidNumberTransformer",
                    "NEW,DUP,LDC long,INVOKESPECIAL Random.<init>(J)V,INVOKEVIRTUAL Random.*",
                    "Call Random.nextGaussian()/nextInt(bound) (unknown name -> IllegalStateException aborts the run), or insert ICONST_0;POP between DUP and LDC.",
                    "3.1 C1"),
            p("C2", "Skidfuscator", "skidfuscator.SkidTryCatchRemoveTransformer",
                    "fake-throw shape in TCB: (ILOAD|LDC),INVOKESTATIC,LDC,JUMP,ACONST_NULL,ATHROW or NEW,DUP,INVOKESPECIAL,ATHROW",
                    "Emit NEW,DUP,INVOKESPECIAL,ASTORE,ALOAD,ATHROW and keep the exception live via getMessage(); or genuinely reachable handler / shared start-handler labels.",
                    "3.1 C2"),
            p("C3", "Skidfuscator", "skidfuscator.SkidFlowTransformer",
                    "class name length 33, 2-3 methods all (I)I, 16-char names, literal 31, self-xor (II)I",
                    "Change name lengths/counts/descriptors; compute 31 as BIPUSH 32;ICONST_1;ISUB; use a table-driven predicate.",
                    "3.1 C3"),
            p("C4", "Skidfuscator", "skidfuscator.SkidStringTransformer",
                    "10-char method name, desc ending I)Ljava/lang/String;, math-op count 24/23 or 5/4, ByteBuffer.wrap chain",
                    "Change name/descriptor/math-op counts; add one runtime-only input; replace ByteBuffer.wrap().asCharBuffer() with new String(bytes, UTF_16).",
                    "3.1 C4"),
            p("C5", "Skidfuscator", "skidfuscator.SkidCleanTransformer",
                    "33-length class, nothing_to_see_here array, ACC_PRIVATE|ACC_TRANSIENT int fields, 4-insn (II)I helpers, single-use locals",
                    "Rename decoy field; use non-transient/non-int fields; helpers longer than 4 instructions; give each local a second ALOAD.",
                    "3.1 C5"),
            p("C6", "Branchlock", "branchlock.BranchlockSaltingTransformer",
                    "ILOAD,ICONST_1,IAND,IFEQ/IFNE,(GOTO); LDC int salt; last-param XOR",
                    "Append a dummy parameter so the salted parameter is not last (getLastParameterSlot is wrong); make salt runtime-derived and pass it via indy/reflection.",
                    "3.1 C6"),
            p("C7", "Branchlock", "branchlock.BranchlockCompabilityStringTransformer",
                    "clinit toCharArray, DUP,LDC,SWAP,LDC,CALOAD,CASTORE, two switches, className[i%len]^salt key",
                    "Move decryption out of <clinit>; use codePoints() instead of toCharArray(); if-cascade instead of switches; runtime-derived key and computed use-site index.",
                    "3.1 C7"),
            p("C8", "Branchlock", "branchlock.BranchlockFlowTransformer",
                    "gated on !tryCatchBlocks.isEmpty(); DUP,JUMP,JUMP,number / DUP,SWAP / ASTORE,ALOAD,JUMP",
                    "Emit flow obfuscation with if/switch and NO try/catch blocks so the pass becomes a no-op; if TCBs are required use DUP_X1/DUP2 instead.",
                    "3.1 C8"),
            p("C9", "GuardProtector", "guardprotector.GuardProtectorStringTransformer",
                    "LDC String,INVOKESTATIC (String)String; decryptor contains IXOR,LDC int,IXOR",
                    "Add a second parameter to the decryptor descriptor; use a runtime hash and an ARX cipher; invoke the decryptor via indy.",
                    "3.1 C9"),
            p("C10", "GuardProtector", "guardprotector.GuardProtectorFlowTransformer",
                    "ICONST_0,LOOKUPSWITCH; GETSTATIC I/Z,ISTORE with no PUTSTATIC anywhere; ILOAD,IFEQ/IFNE; ILOAD,TABLESWITCH",
                    "Add one real PUTSTATIC in a rarely-taken startup path so the field is live; use J or [I descriptors and IF_ICMPNE backups.",
                    "3.1 C10"),
            p("C11", "GuardProtector", "guardprotector.GuardProtectorNumberTransformer",
                    "clinit LDC int size,LDC T_LONG,PUTSTATIC; GETSTATIC,LDC idx,LDC long,LASTORE/LALOAD",
                    "Store longs as int[] pairs or via Arrays.setAll; compute indices; XOR with a non-constant mask so UniversalNumber cannot fold it.",
                    "3.1 C11"),
            p("C12", "Superblaubeere27", "sb27.SuperblaubeereStringTransformer",
                    "desc exactly (String,String)String; getBytes,digest,LDC \"Blowfish\"/\"DES\"/\"AES\",SecretKeySpec; or Base64 XOR",
                    "Use AES/GCM/NoPadding with IV+AAD and Cipher.getInstance(\"AES\"+\"/GCM/NoPadding\") built at runtime; build key and ciphertext via method calls; change descriptor.",
                    "3.1 C12"),
            p("C13", "Superblaubeere27", "sb27.SuperblaubeereInvokeDynamicTransformer",
                    "private static ()V builder GETSTATIC,LDC int,(LDC Type|LDC String),AASTORE; indy name matching -?\\d+",
                    "Use a hash-like non-numeric indy name; build call info through methods; custom BSM descriptor; CONSTANT_Dynamic instead of fixed BSM args.",
                    "3.1 C13"),
            p("C14", "HP888", "hp888.HP888StringTransformer",
                    "LDC String,INVOKESTATIC (String)String; decryptor INVOKESTATIC,LDC Type,INVOKEINTERFACE; key = cpSize ^ name.hashCode() ^ name.hashCode()",
                    "Add a third runtime key component; avoid LDC Type before INVOKEINTERFACE (use Class.forName); change the decryptor descriptor; plant a removal-trap method.",
                    "3.1 C14"),
            p("C15", "HP888", "hp888.HP888PackerTransformer",
                    "any LDC String ending \"==\"; AES-decrypt resources ending suffix; last \"==\" string is the AES key",
                    "Emit URL-safe unpadded base64 so key.get().isEmpty() NPEs, or plant a decoy \"==\" string after the real key so the wrong key is selected; prefer AES-GCM with per-file nonces.",
                    "3.1 C15"),
            p("C16", "UnknownObf1", "unknown.obf1.UnknownObf1_StringByteArrayTransformer",
                    "INVOKESPECIAL String.<init>([B)V with frame-matched ASTORE<-NEWARRAY<-LDC int; BASTORE triples",
                    "Use new String(bytes, StandardCharsets.UTF_8); build arrays via Base64.getDecoder()/Arrays.copyOf; compute BASTORE indices at runtime.",
                    "3.1 C16"),
            p("C17", "WebExploit", "exploit.WebExploitRemoveTransformer",
                    "literal \"<html>\" in class/file/method/field name or descriptor",
                    "URL-encode or split the marker; define the marker-bearing class at runtime from an encrypted resource; keep harmless decoys.",
                    "3.1 C17"),
            p("C18", "Zelix KlassMaster", "zkm.ZelixLongEncryptionMPCTransformer",
                    "PUTSTATIC J <- INVOKEINTERFACE (J)J <- LDC long; factory desc (JJLjava/lang/Object;)*; MethodHandles chain; two LDC long keys; third arg null in SSVM",
                    "Null-caller guard on lookupClass, plus stack/loader/env guards, StackWalker, CodeSource check, native key mixing, stateful/concurrent-map decrypters and shape perturbation.",
                    "3.1 C18"),

            // ---------------------------------------------------------------
            // 3.2 Allatori / Zelix KlassMaster / qProtect
            // ---------------------------------------------------------------
            p("A1", "Allatori", "AllatoriStringTransformer",
                    "decryptor desc (String)String containing String.length(); keys from IntInsnNode operands; POP/POP2;ISTORE selects key pair; context = callerMethodName + callerClass",
                    "Add decoy BIPUSH operands that shift every key index; compute length via toCharArray().length; add a per-class salt to context and a third indy layer.",
                    "3.2 A1"),
            p("Z4", "Zelix KlassMaster", "ZelixUselessTryCatchRemover",
                    "identity method exactly 2 insns ALOAD;ARETURN; handler INVOKESTATIC(identity);ATHROW",
                    "Make the helper longer than 2 instructions (CHECKCAST java/lang/Exception;ARETURN) and use INVOKEVIRTUAL or a different owner.",
                    "3.2 Z4"),
            p("Z5", "Zelix KlassMaster", "ZelixParameters",
                    "descriptor starts ([Ljava/lang/Object;); ALOAD p0;DUP;int const;AALOAD;CHECKCAST with literal index",
                    "Use sparse indices 5/9 to trigger IndexOutOfBoundsException, an extra trailing dummy parameter that gets dropped, runtime index, and unsupported unboxing.",
                    "3.2 Z5"),
            p("Z6", "Zelix KlassMaster", "ZelixLongEncryptionMPCTransformer",
                    "PUTSTATIC J <- INVOKEINTERFACE (J)J; factory desc prefix (JJLjava/lang/Object;); two LDC long keys; lookup().lookupClass()",
                    "Change both descriptors; route keys through locals (LLOAD producers); remove the lookup chain; add a third static field to the fallback decrypter for silent-wrong longs plus the C18 sandbox guards.",
                    "3.2 Z6"),
            p("Z9", "Zelix KlassMaster", "ZelixFieldFlowTransformer",
                    "variant1 8-insn ILOAD;IFEQ;GETSTATIC;ISTORE;IINC;ILOAD;PUTSTATIC; variant2 5-insn GETSTATIC;IFEQ;IINC;ILOAD;PUTSTATIC with unconditional removeAll()",
                    "Insert a real opcode to break contiguity; use IF_ICMPNE; use genuinely different fields so removal changes behaviour (semantic trap).",
                    "3.2 Z9"),
            p("ZS", "Zelix KlassMaster", "ZelixStringTransformer",
                    "(String)[C method with IntInsnNode immediately before IXOR; ([C)String where every IntInsnNode is a key byte; <clinit> first insn IntInsnNode then ANEWARRAY; two ciphertext blobs",
                    "Add decoy BIPUSH/LDC ints; exploit the cipher1 length<2 XOR bug by XORing unconditionally; poison <clinit> extraction and add decoy strings.",
                    "3.2 ZS"),
            p("Q6", "qProtect", "qProtectInvokeDynamicTransformer",
                    "BSM desc exactly (Object,Object,Object,Object)Object; first String LDC = separator; first LOOKUPSWITCH = type map; indy.name = XOR key; bsmArgs[0] = ciphertext; String.split(regex)",
                    "Use a 5-Object BSM descriptor; move ciphertext to bsmArgs[1]; use a regex-metacharacter separator (a.b, x|y, [SEP]); default-charset mismatch with lone surrogates; fewer than 3 switch keys.",
                    "3.2 Q6"),
            p("Q7", "qProtect", "qProtectInvokeDynamicStrongTransformer",
                    "BSM desc (Object,Object,Object)Object; new byte[16] XOR key via ASTORE<-NEWARRAY T_BYTE size 16; ConstantCallSite.<init>; 6-Object findMethodHandle; hex/Base64/XNOR parse; split(sep,4)",
                    "Change new byte[16] to new byte[24] (single change kills the pass); use a 4/5-Object BSM descriptor; computed key pool; XNOR+index; regex separator trap.",
                    "3.2 Q7"),
            p("Q9", "qProtect", "qProtectStringTransformer",
                    "INVOKESTATIC (String,String,String,IIII)String with 7 literal stack producers; salts from i%3 mixing; commented-out caller stack-trace hash",
                    "Enable the caller hash as a REAL key input (callerClassHash ^ callerMethodHash into i%3); change the descriptor; non-literal salts; i%5 plus rotation.",
                    "3.2 Q9"),
            p("Q10", "qProtect", "qProtectAESStringEncryptionTransformer",
                    "(String,String,byte[])String with stack0 GETSTATIC iv; PBEKeySpec.<init>([C[BII)V; IV via NEWARRAY+BASTORE; PBKDF2WithHmacSHA1; AES/CBC/PKCS5; skip 32 bytes",
                    "Make IV not a static field so IvParameterSpec(null) throws; derive one IV byte via a method call; use a 3-arg PBEKeySpec/HMAC-SHA256 and AES-GCM; password not an LDC.",
                    "3.2 Q10"),
            p("QS14", "qProtect", "qProtectStrongStringTransformer",
                    "(II)String; <clinit> first insn number + DUP,num,String,AASTORE; four hardcoded bit-mix formulas; first TableSwitchInsnNode; hardcoded 0xFF/0xFFFF masks",
                    "Use LOOKUPSWITCH so findFirstMatch returns null and the pass NPEs; add decoy numbers; a fifth mix formula; wider masks; change <clinit> shape.",
                    "3.2 QS14"),

            // ---------------------------------------------------------------
            // 3.3 The 41 general / peephole / universal passes
            // ---------------------------------------------------------------
            p("CGF", "General", "ComposedGeneralFlow",
                    "container order InvalidMethodClean -> InlineStaticField -> InlineLocalVariables -> UniversalFlow -> PeepholeClean",
                    "Poison the first pass with one ASM-invalid-but-JVM-legal method called only via getDeclaredMethod (deletion makes reflection throw), or use a late-bloom decoy.",
                    "3.3 CGF"),
            p("CGR", "General", "ComposedGeneralRepair",
                    "container order AccessRepair -> AnnotationFilter -> TryCatchRepair -> UnknownAttributeClean -> SignatureClean -> MethodDebugInfoClean -> ClassDebugInfoClean",
                    "Hide branch keys in class-level visible annotations (AnnotationClean is not in this container) and use handler-before-end try/catch layouts so legal handlers are deleted.",
                    "3.3 CGR"),
            p("CPP", "General", "ComposedPeepholeClean",
                    "container DeadCodeClean -> NopClean -> UnUsedLabelClean -> UselessGotosClean -> UselessTryCatchClean -> rerun-on-change PopUnUsedLocals/UselessPopClean",
                    "Craft A/B mutually re-exposing garbage so rerun-on-change recursion causes StackOverflowError; note DeadCodeClean runs first and erases unreachable decoys.",
                    "3.3 CPP"),
            p("UF", "General", "UniversalFlow",
                    "CleanRedundantJumps -> CleanRedundantSwitches -> UniversalNumber -> DeadCodeClean, fixed order",
                    "Ordering exploit: switch folding runs before constant folding, so make selectors from IF_ACMPEQ on interned literals, IDIV-by-zero or a custom hash that the frame interpreter cannot fold.",
                    "3.3 UF"),
            p("UN", "General", "UniversalNumber",
                    "InlineConstantValues -> EmptyArrayLength -> UselessPopClean",
                    "Use ANEWARRAY/MULTIANEWARRAY instead of NEWARRAY for length obfuscation so the EmptyArrayLength sub-pass dies.",
                    "3.3 UN"),
            p("#4", "General", "LineNumberClean",
                    "any LineNumberNode (unconditional)",
                    "Flood with thousands of line nodes for DoS, and add a runtime guard getStackTrace()[0].getLineNumber() != MAGIC so stripping (-1) makes the jar exit.",
                    "3.3 #4"),
            p("#5", "General", "InvalidMethodClean",
                    "ASM Analyzer<BasicInterpreter> throws on the method",
                    "Ship a JVM-legal but ASM-illegal method (unreachable POP behind GOTO, ambiguous RET) and make it the reflectively called decryptor.",
                    "3.3 #5"),
            p("#6", "General", "ClassDebugInfoClean",
                    "unconditional class debug-info removal",
                    "Coordinate with SourceFileNameRecover: hostile sourceFile such as \"A/B.java\" corrupts rename before being nulled.",
                    "3.3 #6"),
            p("#7", "General", "AnnotationClean",
                    "unconditional (bug: class visibleAnnotations never nulled)",
                    "Put configuration or keys in class-level visible annotations so they survive even the most aggressive cleaner here.",
                    "3.3 #7"),
            p("#9", "General", "LocalVariableNamesClean",
                    "unconditional (localVariables = null)",
                    "Use LocalVariableTable entries as the only use keeping labels alive for #16/#17.",
                    "3.3 #9"),
            p("#10", "General", "ParametersInfoClean",
                    "unconditional method parameter-name removal",
                    "Compile with -parameters and guard with getParameters()[0].getName().equals(\"magic\") so stripping to arg0 fires the check.",
                    "3.3 #10"),
            p("#11", "General", "TryCatchRemover",
                    "unconditional standalone try/catch removal",
                    "Derive a key inside catch so finally cleanup stops running and the failure is subtle rather than a crash.",
                    "3.3 #11"),
            p("#12", "General", "SignatureClean",
                    "unconditional generic Signature removal",
                    "Use as cover (generics are compile-time); keep a framework-based generic self-check that breaks when stripped.",
                    "3.3 #12"),
            p("#13", "General", "UnknownAttributeClean",
                    "Attribute.isUnknown()",
                    "Smuggle the blob as a KNOWN attribute type (Deprecated, RuntimeInvisibleAnnotations) with valid structure.",
                    "3.3 #13"),
            p("#14", "General", "DeadCodeClean",
                    "ASM frame == null",
                    "Put real logic in code ASM treats as unreachable but the JVM reaches (JSR aliasing, exception edge) with opaque predicates ASM cannot fold (IF_ACMPEQ, div-by-zero).",
                    "3.3 #14"),
            p("#15", "General", "NopClean",
                    "opcode NOP",
                    "Make NOPs load-bearing alignment markers for a custom runtime parser and protect them with a raw-byte checksum.",
                    "3.3 #15"),
            p("#16", "General", "UnUsedLabelClean",
                    "label not in jump/switch/trycatch/LVT/line references",
                    "Keep junk labels via dummy LineNumberNode/LVT; note FrameNode and attribute references are NOT in the keep-set.",
                    "3.3 #16"),
            p("#17", "General", "UselessGotosClean",
                    "GOTO to immediately following label used once",
                    "Add a second reachable reference to the label or make it an LVT boundary; ~10^4 gotos give an O(n^2) DoS.",
                    "3.3 #17"),
            p("#18", "General", "UselessPopClean",
                    "POP over constant/var-load producer with no other consumer",
                    "Make the producer INVOKESTATIC foo(), GETFIELD, LCMP or div-by-zero so canPop is false.",
                    "3.3 #18"),
            p("#19", "General", "UselessTryCatchClean",
                    "handler.next().opcode == ATHROW",
                    "Insert ASTORE k;ALOAD k or CHECKCAST between the handler label and ATHROW (bare NOP is removed earlier).",
                    "3.3 #19"),
            p("#20", "General", "PopUnUsedLocalVariables",
                    "store not in getVarUsages().keySet()",
                    "Exploit the RET hole: getVarUsages ignores RetInsnNode, so a JSR return-address ASTORE looks unused and is replaced by POP, making RET read garbage.",
                    "3.3 #20"),
            p("#21", "General", "JsrInliner",
                    "any JSR instruction (Zelix only)",
                    "Use multiple RETs / a shared entry / a JSR target that is also a switch target so the adapter throws or miscompiles; code explosion past 64 KB.",
                    "3.3 #21"),
            p("#22", "General", "ExpandDups",
                    "DUP-family over a one-way constant producer",
                    "Make the duplicated value non-constant (INVOKESTATIC, GETFIELD) to disable both #22 and #18; nested DUP_X2 causes blowup.",
                    "3.3 #22"),
            p("#23", "General", "InlineStaticArrayField",
                    "stub that throws UnsupportedOperationException",
                    "Already immune; if enabled use non-constant indices, unusual array types or reflective element overwrite.",
                    "3.3 #23"),
            p("#24", "General", "InlineLocalVariables",
                    "constant single-use local or adjacent store/load pairs",
                    "Use non-monotonic local indices, a second load, an extra non-store instruction between store and load, or a load in null-frame code.",
                    "3.3 #24"),
            p("#25", "General", "InlineStaticField",
                    "one constant PUTSTATIC in <clinit>, never elsewhere",
                    "Write the field twice to disqualify it, or initialize key=5 then mutate reflectively so the hardcoded 5 produces silent wrong behaviour.",
                    "3.3 #25"),
            p("#26", "General", "AccessRepair",
                    "fixed list of bad access flags",
                    "Encode a marker in surviving flags (ACC_FINAL etc.) and name a real method lambda$secret$0 so RecoverSynthetics re-adds ACC_SYNTHETIC and decompilers hide it.",
                    "3.3 #26"),
            p("#27", "General", "AnnotationFilter",
                    "malformed annotation descriptor",
                    "Only well-formed L...; descriptors survive, making class annotations the ideal place for runtime-readable config.",
                    "3.3 #27"),
            p("#28", "General", "TryCatchRepair",
                    "start>=handler, start>=end, handler<=end, missing labels",
                    "Use a JVM-legal handler before the end label so the legal handler is deleted; strip throws declarations for reflection/proxy mismatch.",
                    "3.3 #28"),
            p("#31", "General", "StringBuilderTransformer",
                    "NEW StringBuilder;DUP;append(LDC String)*;toString",
                    "Use another append overload or make one append non-LDC; note new StringBuilder(capacity) leaves the capacity on the stack and is invalid bytecode.",
                    "3.3 #31"),
            p("#32", "General", "SourceFileNameRecover",
                    "sourceFile != null",
                    "Use a hostile sourceFile (\"../Escape.java\", NUL) that becomes a malformed internal name/path on recovery.",
                    "3.3 #32"),
            p("#33", "General", "Remapper",
                    "unconditional member renaming",
                    "Keep reflection string literals such as getDeclaredMethod(\"decrypt\",...) so renamed members miss and throw NoSuchMethodException; omit library overrides for AbstractMethodError.",
                    "3.3 #33"),
            p("#34", "General", "RecoverSynthetics",
                    "method name starts with lambda$ -> set ACC_SYNTHETIC",
                    "Name an important real method lambda$foo$0 so decompilers hide it.",
                    "3.3 #34"),
            p("#35", "General", "InlinePureFunctions",
                    "no IMPURE_OPCODES (GETFIELD/GETSTATIC/any INVOKE/NEW/PUT*)",
                    "Add one GETSTATIC; note ATHROW is not considered impure so inlining turns throw e into GOTO end (exception silently swallowed); watch var-index collisions.",
                    "3.3 #35"),
            p("#36", "General", "CleanRedundantJumps",
                    "predictIf only folds Integer/null constants",
                    "Use LDC \"abc\";IFNULL, LDC 5L;IFEQ, IF_ACMPEQ/IF_ACMPNE (never folded - interned literals are a perfect opaque predicate), or caught div-by-zero.",
                    "3.3 #36"),
            p("#37", "General", "CleanRedundantSwitches",
                    "selector constant must be an Integer",
                    "Use a custom hash helper (String.hashCode IS folded), merge two constants from branches, or an out-of-range constant for ArrayIndexOutOfBoundsException abort.",
                    "3.3 #37"),
            p("#38", "General", "EmptyArrayLength",
                    "ARRAYLENGTH <- NEWARRAY <- number",
                    "Use ANEWARRAY/MULTIANEWARRAY, or a negative size so removing the check becomes a semantic trap (NegativeArraySizeException).",
                    "3.3 #38"),
            p("#39", "General", "InlineConstantValues",
                    "getConstantValue() != null",
                    "Use multiple producers with different constants, Handle/ConstantDynamic, an unregistered method, div-by-zero or temp-label leak to corrupt the method on exception.",
                    "3.3 #39"),
            p("#40", "General", "UniversalStringPool",
                    "PUTSTATIC String[] with all AASTORE slots non-null",
                    "One null slot kills the pool; use new String(...)/StringBuilder values and computed indices; inlining the pool in <clinit> makes the pass delete <clinit> itself.",
                    "3.3 #40"),
            p("#41", "General", "UniversalNumberPool",
                    "PUTSTATIC of boxed/primitive array with every slot constant",
                    "Use Double[]/doubleValue() or char[]/CALOAD (not covered), one computed slot, <clinit> inlining, or reflective mutation for silent wrong constants.",
                    "3.3 #41"),

            // ---------------------------------------------------------------
            // Universal supporting passes ("master keys" of the tool)
            // ---------------------------------------------------------------
            p("U-ISF", "Universal", "InlineStaticFieldTransformer",
                    "PUTSTATIC appears exactly once in <clinit> with a one-way constant producer and nowhere else",
                    "Write every target field twice - disqualifies ZKM keys, qProtect IVs/salts and Allatori keys in one move.",
                    "3.2 universal"),
            p("U-NP", "Universal", "UniversalNumberPoolTransformer",
                    "every indexed slot of NEWARRAY must be a constant Number",
                    "Make one slot runtime-computed so the whole pool is rejected.",
                    "3.2 universal"),
            p("U-SP", "Universal", "UniversalStringPoolTransformer",
                    "every slot of a static String[] must be a constant String",
                    "Make one String runtime-built so the whole pool is rejected.",
                    "3.2 universal"),
            p("U-LV", "Universal", "InlineLocalVariablesTransformer",
                    "single-use constant local / adjacent store-load pairs",
                    "Reuse a local at least twice so it is no longer single-use.",
                    "3.2 universal"),
            p("U-SB", "Universal", "StringBuilderTransformer",
                    "NEW StringBuilder; append(LDC)*; toString",
                    "Append at least one non-LDC value so the pattern does not match.",
                    "3.2 universal"),
            p("U-JUMP", "Universal", "CleanRedundantJumps/Switches",
                    "frame-predicted constant conditions",
                    "Derive conditions from mutable state so they are never predicted constant.",
                    "3.2 universal"),
            p("U-ARR", "Universal", "EmptyArrayLengthTransformer",
                    "ARRAYLENGTH on NEWARRAY",
                    "Allocate via a method call so the array producer is not recognized.",
                    "3.2 universal"),

            // ---------------------------------------------------------------
            // 3.4 ZKM-27 full deobfuscator — unique / novel patches
            // ---------------------------------------------------------------
            p("ZKM27-01", "ZKM-27", "ZkmStringDecryptor / ZkmDesConstantEvaluator",
                    "Cipher.getInstance(\"DES/CBC/PKCS5Padding\") with new IvParameterSpec(new byte[8]) (zero IV); enumerates only CBC_PKCS5 and CBC_NO_PADDING",
                    "Nonzero key-derived IV (first 8 bytes of SHA-256(long key)) in emitter and runtime decoder so every offline DES attempt fails PKCS padding; runtime-assembled \"DES/CBC/\"+mode.",
                    "3.4 novel #1"),
            p("ZKM27-02", "ZKM-27", "ZkmMemberIndyDeobfuscator / ZkmMemberIndyDirectizer / ResolverModel.build",
                    "candidate.min == 0 && candidate.max == 62 && 63 labels in the 63-case TABLESWITCH; trailing J,J BSM; no bsmArgs; (JJ)I index",
                    "Emit the 63-case TABLESWITCH with lowValue = 1 via the explicit constructor, adjust case arithmetic, add a dummy bsmArgs entry and use a 4-arg BSM descriptor.",
                    "3.4 novel #2"),
            p("ZKM27-03", "ZKM-27", "JCE DES cipher factories (string/direct/PKCS5/NoPadding)",
                    "previous instanceof LdcInsnNode && algorithm.equals(\"DES/CBC/PKCS5Padding\"); descriptor (Ljava/lang/String;)Ljavax/crypto/Cipher;",
                    "Build \"DES/CBC/\"+mode with StringBuilder and call Cipher.getInstance(String, Provider) to break the exact algorithm-LDC and descriptor detectors at once.",
                    "3.4 novel #3"),
            p("ZKM27-04", "ZKM-27", "ZkmOpaquePredicateDeobfuscator",
                    "static I/Z/String/array field with <=1 PUTSTATIC and unary IFEQ/IFNE/IFNULL/IFNONNULL",
                    "Use IFGT/IFLE opaque guards with doubled DUP;PUTSTATIC;PUTSTATIC writes, or an instance field/array element, or a binary IF_ICMPEQ guard (isUnaryConsumer only handles four unary opcodes).",
                    "3.4 #29"),
            p("ZKM27-05", "ZKM-27", "ZkmExceptionIdentityDeobfuscator",
                    "static (LType;)LType; body exactly ALOAD_0;ARETURN; dummy first-insn ATHROW",
                    "Insert DUP;POP before ARETURN/ATHROW and make the helper non-static or return a supertype plus CHECKCAST so the ACC_STATIC check fails.",
                    "3.4 #30"),
            p("ZKM27-06", "ZKM-27", "ZkmParameterUnpackDeobfuscator",
                    "([Ljava/lang/Object;)R with ALOAD_0;DUP;ICONST;AALOAD;CHECKCAST;valueOf and expectedIndex == 0",
                    "Insert a leading dummy array element so expectedIndex == 0 fails, box via a helper instead of java/lang/...valueOf, and add DUP_X2 outside isPackOnly's allowed list.",
                    "3.4 #31"),
            p("ZKM27-07", "ZKM-27", "ZkmLongKeyEvaluator",
                    "exact method names a0,a1,b0,c0,d0,d1,d2,b; 64-entry int[] permutation; STATE.a(JJObject)",
                    "Rename real state methods to neutral glyphs, use a 32- or 128-entry permutation, and change the bootstrap owner seed from ACONST_NULL/Lookup.lookupClass() to a static null field.",
                    "3.4 #5"),
            p("ZKM27-08", "ZKM-27", "ConstantResidualIslandCleaner",
                    "exact 6-insn sequence int-const,long,long,LXOR,POP2,POP via nextCode()",
                    "Insert a single NOP between the two long operands because nextCode() does not skip NOPs, breaking the exact 6-instruction shape.",
                    "3.4 #35"),
            p("ZKM27-09", "ZKM-27", "ZkmXorStringDeobfuscator",
                    "zero-based 6-case TABLESWITCH with 7 XOR keys; >=254-case shuffle switch; rolling >>>3 | <<5; slot formula",
                    "Move the 7 keys into a static [I (no array-key path), change the rolling mix to >>>5 | <<3, apply the 0x3FFF mask and bias the slot with (...+bias)&0xFFFF.",
                    "3.4 #1"),
            p("ZKM27-10", "ZKM-27", "ZkmXorIntLongDeobfuscator",
                    "(IJ)I/J with LAND 32767, IXOR, GETSTATIC [J and one LDC long key",
                    "Two-stage masking after L2I with 0x3FFF, re-type the table from [J to [Long]/[[J, and add a per-site salt.",
                    "3.4 #2"),
            p("ZKM27-11", "ZKM-27", "ZkmBootstrapSupportCleaner",
                    "BSM link/resolve descriptors plus MutableCallSite",
                    "Implement E4 with custom MutableCallSite/SwitchPoint morphing and custom CallSite subclasses so the cleaner's fixed descriptors miss.",
                    "3.4 #41 / E4"),
            p("ZKM27-12", "ZKM-27", "ZkmRuntimeClosureDeobfuscator",
                    "whole 4-class long-key runtime closure detected and deleted all-or-nothing",
                    "Move the closure to hidden classes / a custom classloader with encrypted-at-rest bytes and native-root key material so the 4-class shape no longer exists.",
                    "3.4 #42"),
            p("ZKM27-13", "ZKM-27", "ZkmChangeLogRenamer",
                    "parses ChangeLog.txt arrows to drive renaming",
                    "Emit a fake/random noise changelog so recovered names are meaningless.",
                    "3.4 #47 / 3.1 A"),
            p("ZKM27-14", "ZKM-27", "ControlFlowDeobfuscator (7 reductions, 12-round fixed point)",
                    "12-round fixed-point CFG simplification",
                    "Use branch-based flattening with full frame recomputation and MutableCallSite/SwitchPoint morphing (E4), which survives the fixed point.",
                    "3.4 #32"),
            p("ZKM27-15", "ZKM-27", "Direct-string / PKCS5 / state-array / state-switch DES passes (#15-22)",
                    "Cipher.getInstance(\"DES/CBC/PKCS5Padding\") with previous LdcInsnNode; unique String.intern() sink; zero IV; new String(bytes,\"ISO-8859-1\")",
                    "Nonzero IV, Cipher.getInstance(String, Provider), a hand-written byte-to-char loop, and ciphertext stored in [B instead of LDC long.",
                    "3.4 #15-22"),
            p("ZKM27-16", "ZKM-27", "NoPadding DES passes (#24-28)",
                    "one DES call, two literal longs, one static-final long write; GETSTATIC,LDC mask,LXOR,LSTORE",
                    "Apply the nonzero-IV change, runtime-assembled algorithm string, route keys through locals, and write the static field twice.",
                    "3.4 #24-28"),

            // ---------------------------------------------------------------
            // 3.5 Newly researched deobfuscators (docs/research/MORE_DEOBFUSCATORS.md)
            // ---------------------------------------------------------------
            p("NT-TTVM", "Threadtear", "me.nov.threadtear.asm.vm.VM / Sandbox (generic executions)",
                    "sandboxed JVM executes a (String)String decryptor with constant args; no StackWalker/CodeSource/caller check means the VM can reproduce the plaintext",
                    "Emit a decryptor that checks StackWalker.getCallerClass() against me.nov.threadtear.asm.vm.VM, MethodHandles.lookup().lookupClass() and a non-null java/security/CodeSource, returning poison otherwise",
                    "3.5 NT-1"),
            p("NT-REC-INL", "Recaf", "Call result inlining / Static value inlining / Opaque constant folding",
                    "Evaluator.canEvaluate folds pure-Java helpers (Math.max(5,10)) and <clinit> static fields written exactly once",
                    "Emit a static helper driven by mutable static state, System.nanoTime and IdentityHashMap, and feed its call result to the decryptor; write the field again from an ordinary method",
                    "3.5 NT-2"),
            p("NT-REC-FLOW", "Recaf", "Stack frame removal / Goto inlining / Dead code removal",
                    "junk frames and forward gotos to single-use labels are normalized away without changing the intended flow",
                    "Emit a real LOOKUPSWITCH dispatcher with four cross-jumping edges to a shared handler label and a backward GOTO, so naive frame/goto rewriting changes semantics",
                    "3.5 NT-3"),
            p("NT-OPA-SBX", "opastorello", "general.SandboxStringTransformer (sandbox string decryption)",
                    "constant-argument INVOKESTATIC to a workspace String decryptor; caller-sensitivity is satisfied by generating a same-named trampoline class and invoking it directly",
                    "Require a MethodHandles.Lookup obtained in the CALLER class plus a caller-class-name derived key component; null or foreign lookups (sandbox/trampoline) return poison",
                    "3.5 NT-4"),
            p("NT-JMD-STR", "JMD", "genericstringdeobfuscator / smokescreen",
                    "one-hop constant propagation from the immediate caller; field accesses and non-constant array indices are ignored, Java 6/BCEL cannot parse newer class files",
                    "Derive the key from Runtime.version().feature() through GETSTATIC fields, store mixed values in an int[] at computed indices (no plain byte[] table), and read with a computed index",
                    "3.5 NT-5"),
            p("NT-ZKM-DEC", "zelixkiller", "s11 / sivm11 (legacy ZKM string deobfuscators)",
                    "DES/Cipher.getInstance(\"DES/CBC/PKCS5Padding\") with a zero IV and a static-BSM invokedynamic identify the ZKM-11 string decryptor",
                    "Keep a decoy that has the DES + zero-IV + static-BSM indy shape but returns poison when executed, and move the real decryption to a runtime-key XOR with no DES/Cipher fingerprint",
                    "3.5 NT-6")
    );

    /**
     * Patch id -> emitter class in {@code com.aegisj.patchemit}. Every id listed here is emitted
     * as real bytecode by {@code PatchEmitterPass}; ids absent from this map must appear in
     * {@link #BLOCKERS} with an exact technical reason (no silent catalogue-only no-ops).
     */
    private static final Map<String, String> EMITTER_IDS = Map.ofEntries(
            // 3.1 Skidfuscator / Branchlock / GuardProtector / SB27 / HP888 / ZKM sandbox
            entry("C1", "SkidEmitters"), entry("C2", "SkidEmitters"),
            entry("C3", "SkidEmitters"), entry("C4", "SkidEmitters"),
            entry("C5", "SkidEmitters"), entry("C6", "SkidEmitters"),
            entry("C7", "SkidEmitters"), entry("C8", "SkidEmitters"),
            entry("C9", "SkidEmitters"), entry("C10", "SkidEmitters"),
            entry("C11", "SkidEmitters"), entry("C12", "SkidEmitters"),
            entry("C13", "SkidEmitters"), entry("C14", "SkidEmitters"),
            entry("C15", "SkidEmitters"), entry("C16", "SkidEmitters"),
            entry("C18", "SkidEmitters"),
            // 3.2 Allatori / Zelix / qProtect + universal supporting passes
            entry("A1", "ZelixQprotectEmitters"), entry("Z4", "ZelixQprotectEmitters"),
            entry("Z5", "ZelixQprotectEmitters"), entry("Z6", "ZelixQprotectEmitters"),
            entry("Z9", "ZelixQprotectEmitters"), entry("ZS", "ZelixQprotectEmitters"),
            entry("Q6", "ZelixQprotectEmitters"), entry("Q7", "ZelixQprotectEmitters"),
            entry("Q9", "ZelixQprotectEmitters"), entry("Q10", "ZelixQprotectEmitters"),
            entry("QS14", "ZelixQprotectEmitters"),
            entry("U-ISF", "UniversalEmitters"), entry("U-NP", "UniversalEmitters"),
            entry("U-SP", "UniversalEmitters"), entry("U-LV", "UniversalEmitters"),
            entry("U-SB", "UniversalEmitters"), entry("U-JUMP", "UniversalEmitters"),
            entry("U-ARR", "UniversalEmitters"),
            // 3.3 general / peephole / universal containers and individual passes
            entry("CGF", "GeneralEmitters"), entry("CGR", "GeneralEmitters"),
            entry("CPP", "GeneralEmitters"), entry("UF", "GeneralEmitters"),
            entry("UN", "GeneralEmitters"),
            entry("#4", "GeneralEmitters"), entry("#6", "GeneralEmitters"),
            entry("#7", "GeneralEmitters"), entry("#9", "GeneralEmitters"),
            entry("#10", "GeneralEmitters"), entry("#11", "GeneralEmitters"),
            entry("#12", "GeneralEmitters"), entry("#13", "GeneralEmitters"),
            entry("#14", "GeneralEmitters"), entry("#15", "GeneralEmitters"),
            entry("#16", "GeneralEmitters"), entry("#17", "GeneralEmitters"),
            entry("#18", "GeneralEmitters"), entry("#19", "GeneralEmitters"),
            entry("#22", "GeneralEmitters"), entry("#23", "GeneralEmitters"),
            entry("#24", "GeneralEmitters"), entry("#25", "GeneralEmitters"),
            entry("#26", "GeneralEmitters"), entry("#27", "GeneralEmitters"),
            entry("#28", "GeneralEmitters"), entry("#31", "GeneralEmitters"),
            entry("#32", "GeneralEmitters"), entry("#33", "GeneralEmitters"),
            entry("#34", "GeneralEmitters"), entry("#35", "GeneralEmitters"),
            entry("#36", "GeneralEmitters"), entry("#37", "GeneralEmitters"),
            entry("#38", "GeneralEmitters"), entry("#39", "GeneralEmitters"),
            entry("#40", "GeneralEmitters"), entry("#41", "GeneralEmitters"),
            // 3.4 ZKM-27
            entry("ZKM27-01", "ZkmEmitters"), entry("ZKM27-02", "ZkmEmitters"),
            entry("ZKM27-03", "ZkmEmitters"), entry("ZKM27-04", "ZkmEmitters"),
            entry("ZKM27-05", "ZkmEmitters"), entry("ZKM27-06", "ZkmEmitters"),
            entry("ZKM27-07", "ZkmEmitters"), entry("ZKM27-08", "ZkmEmitters"),
            entry("ZKM27-09", "ZkmEmitters"), entry("ZKM27-10", "ZkmEmitters"),
            entry("ZKM27-11", "ZkmEmitters"), entry("ZKM27-12", "ZkmEmitters"),
            entry("ZKM27-13", "ZkmEmitters"), entry("ZKM27-14", "ZkmEmitters"),
            entry("ZKM27-15", "ZkmEmitters"), entry("ZKM27-16", "ZkmEmitters"),
            // 3.5 newly researched deobfuscators
            entry("NT-TTVM", "NewToolEmitters"), entry("NT-REC-INL", "NewToolEmitters"),
            entry("NT-REC-FLOW", "NewToolEmitters"), entry("NT-OPA-SBX", "NewToolEmitters"),
            entry("NT-JMD-STR", "NewToolEmitters"), entry("NT-ZKM-DEC", "NewToolEmitters")
    );

    /**
     * Ids that could NOT be emitted, with the exact technical reason. These are honest blockers:
     * each was attempted and failed for the cited JVM/ASM constraint, not left as a research note.
     */
    private static final Map<String, String> BLOCKERS = Map.of(
            "C17", "JVMS 4.2.2 forbids '<' and '>' in unqualified names (only <init>/<clinit> excepted); "
                    + "a literal '<html>' cannot be a class/field/method name or descriptor. It can only be an LDC string, "
                    + "which WebExploitRemoveTransformer does not inspect.",
            "#5", "JarWriter.serialize(node, true, ws) instantiates ClassWriter.COMPUTE_FRAMES "
                    + "(JarWriter.java:120-121,218); an ASM Analyzer<BasicInterpreter>-invalid method cannot be serialized "
                    + "through that path without ASM throwing, and no raw ClassWriter(0) escape hatch is in this file's ownership.",
            "#20", "RET / JSR return-address locals cannot be emitted: class files >= 50 (V17 here) forbid jsr/ret "
                    + "(JVMS 4.10.1.9) and ASM COMPUTE_FRAMES in JarWriter.java:218 rejects them, so the "
                    + "getVarUsages() RET hole cannot be represented.",
            "#21", "JsrInliner requires a JSR instruction; jsr/ret are forbidden in V17 class files and rejected by "
                    + "ASM COMPUTE_FRAMES in JarWriter.java:218; emitting it would produce an unloadable class."
    );

    /** All known patches, immutable, in plan order, each carrying emitter/blocker status. */
    public static final List<VendorPatch> ALL = RAW.stream().map(PatchCatalog::withStatus).toList();

    private static VendorPatch withStatus(VendorPatch raw) {
        String emitterId = EMITTER_IDS.get(raw.id());
        if (emitterId != null) {
            return new VendorPatch(raw.id(), raw.vendor(), raw.targetPass(), raw.detectionSignature(),
                    raw.mitigation(), raw.planSection(), emitterId);
        }
        String reason = BLOCKERS.get(raw.id());
        if (reason != null) {
            return new VendorPatch(raw.id(), raw.vendor(), raw.targetPass(), raw.detectionSignature(),
                    raw.mitigation(), raw.planSection(), false, "", reason);
        }
        throw new IllegalStateException("Patch " + raw.id() + " has neither an emitter nor a blocker reason");
    }

    private static Map.Entry<String, String> entry(String id, String emitterId) {
        return Map.entry(id, emitterId);
    }

    private PatchCatalog() {
    }

    /**
     * Patches for one adversary vendor. Matching is case-insensitive and also accepts a
     * substring (so "zkm" finds "ZKM-27" and "general" finds every general pass).
     */
    public static List<VendorPatch> byVendor(String vendor) {
        if (vendor == null || vendor.isBlank()) return List.of();
        String q = vendor.trim().toLowerCase(Locale.ROOT);
        List<VendorPatch> out = new ArrayList<>();
        for (VendorPatch patch : ALL) {
            String v = patch.vendor().toLowerCase(Locale.ROOT);
            if (v.equals(q) || v.contains(q)) out.add(patch);
        }
        return List.copyOf(out);
    }

    /** Short human-readable summary: total patches, emitter coverage and counts per vendor. */
    public static String summary() {
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (VendorPatch patch : ALL) counts.merge(patch.vendor(), 1, Integer::sum);
        StringBuilder sb = new StringBuilder();
        sb.append("AegisJ adversarial patch catalogue: ").append(ALL.size()).append(" patches across ")
                .append(counts.size()).append(" vendors/sections\n");
        sb.append(emitterCountsLine());
        counts.forEach((vendor, count) -> sb.append(String.format("  %-20s %3d%n", vendor, count)));
        return sb.toString();
    }

    /** One-line emitter coverage totals. */
    public static String emitterCountsLine() {
        return String.format("Emitter coverage: %d emitted, %d blocked, %d catalogue-only (%d total)%n",
                emittedCount(), blockedCount(), ALL.size() - emittedCount() - blockedCount(), ALL.size());
    }

    /** Number of entries backed by a real ASM emitter. */
    public static long emittedCount() {
        return ALL.stream().filter(VendorPatch::emitted).count();
    }

    /** Number of honestly blocked entries. */
    public static long blockedCount() {
        return ALL.stream().filter(VendorPatch::blocked).count();
    }

    /**
     * Full per-entry status report used by {@code --emitted}: counts, then one line per patch
     * with its exact blocker reason (blocked entries) or emitter id (emitted entries).
     */
    public static String emitterCoverageReport() {
        StringBuilder sb = new StringBuilder("Emitter coverage report\n");
        sb.append(emitterCountsLine());
        sb.append(String.format("%-10s %-9s %-22s %s%n", "ID", "STATUS", "EMITTER", "DETAIL"));
        for (VendorPatch patch : ALL) {
            String detail = patch.blocked() ? patch.blockedReason() : patch.emitterId();
            sb.append(String.format("%-10s %-9s %-22s %s%n",
                    patch.id(), patch.status(), patch.emitterId(), detail));
        }
        return sb.toString();
    }

    /** Coverage counts grouped by plan section, then by vendor. */
    public static String coverageReport() {
        Map<String, Integer> bySection = new LinkedHashMap<>();
        Map<String, Integer> byVendor = new LinkedHashMap<>();
        for (VendorPatch patch : ALL) {
            bySection.merge(patch.planSection(), 1, Integer::sum);
            byVendor.merge(patch.vendor(), 1, Integer::sum);
        }
        StringBuilder sb = new StringBuilder("Coverage by plan section:\n");
        bySection.forEach((section, count) -> sb.append(String.format("  %-18s %3d%n", section, count)));
        sb.append("Coverage by vendor:\n");
        byVendor.forEach((vendor, count) -> sb.append(String.format("  %-20s %3d%n", vendor, count)));
        return sb.toString();
    }
}
