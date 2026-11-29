import com.aegisj.nativebridge.NativeRoot;
import com.aegisj.rt.AegisRuntime;
import com.aegisj.rt.CipherKit;

import java.lang.reflect.Method;
import java.util.Arrays;

/**
 * ITEM-A verification probe (not part of the build; launched with single-file mode):
 *   java -cp build\classes docs\reports\ItemAProbe.java
 */
public class ItemAProbe {
    private static final long SEED = 12345L;
    private static final String OWNER = "sample/Sample";
    private static final String PLAIN = "AEGISJ-LICENSE-OK";

    public static void main(String[] args) throws Exception {
        System.out.println("backend=" + NativeRoot.backend()
                + " isAvailable=" + NativeRoot.isAvailable()
                + " platform=" + NativeRoot.platformTag());
        long before = NativeRoot.nativeMixCount();
        NativeRoot.chachaMix(new byte[32], new byte[12], new byte[32]);
        long after = NativeRoot.nativeMixCount();
        System.out.println("nativeMixCount.before=" + before + " after=" + after
                + " nativePathTaken=" + (after > before));

        Method keyMethod = CipherKit.class.getDeclaredMethod(
                "key", long.class, String.class, int.class);
        keyMethod.setAccessible(true);

        byte[] kDefault = key(keyMethod, true, false, false);
        byte[] kNoRoot = key(keyMethod, false, false, false);
        byte[] kAll = key(keyMethod, true, true, true);
        byte[] kBootstrap = key(keyMethod, true, true, false);
        byte[] kVm = key(keyMethod, true, false, true);
        System.out.println("key(default chachaNativeRoot=true )=" + hex(kDefault));
        System.out.println("key(chachaNativeRoot=false)        =" + hex(kNoRoot));
        System.out.println("key(nativeBootstrap=true)          =" + hex(kBootstrap));
        System.out.println("key(nativeInterpreter=true)        =" + hex(kVm));
        System.out.println("key(all three on)                  =" + hex(kAll));
        System.out.println("different.wrongRoot=" + (!Arrays.equals(kDefault, kNoRoot))
                + " different.bootstrap=" + (!Arrays.equals(kDefault, kBootstrap))
                + " different.vm=" + (!Arrays.equals(kDefault, kVm))
                + " different.all=" + (!Arrays.equals(kDefault, kAll)));

        // Matching config decrypts exactly; mismatched config returns the poison string.
        CipherKit.configureNativeFeatures(true, false, false);
        String token = CipherKit.encryptString(PLAIN, SEED, OWNER, CipherKit.TIER_STRONG);
        String ok = CipherKit.decryptString(token, SEED, OWNER, CipherKit.TIER_STRONG);
        CipherKit.configureNativeFeatures(false, false, false);
        String poisoned = CipherKit.decryptString(token, SEED, OWNER, CipherKit.TIER_STRONG);
        System.out.println("decrypt.sameConfig=" + ok);
        System.out.println("decrypt.mismatchedConfig=" + poisoned);
        System.out.println("decrypt.plain=" + PLAIN.equals(ok)
                + " decrypt.poison=" + CipherKit.POISON_STRING.equals(poisoned));

        // Native bootstrap / VM opcode decode are observable, not silent no-ops.
        CipherKit.configureNativeFeatures(true, false, false);
        long seedOff = AegisRuntime.bootstrapSeed(SEED);
        CipherKit.configureNativeFeatures(true, true, false);
        long seedOn = AegisRuntime.bootstrapSeed(SEED);
        System.out.println("bootstrapSeed.off=" + seedOff + " on=" + seedOn
                + " changed=" + (seedOff != seedOn));

        CipherKit.configureNativeFeatures(true, false, false);
        int opOff = AegisRuntime.decodeVmOpcode(0x12345678, 0xABCD);
        CipherKit.configureNativeFeatures(true, false, true);
        int opOn = AegisRuntime.decodeVmOpcode(0x12345678, 0xABCD);
        System.out.printf("decodeVmOpcode.off=0x%08x on=0x%08x changed=%s%n",
                opOff, opOn, opOff != opOn);

        // FORTRESS requirement: fail fast when the native root is missing.
        System.setProperty("aegisj.profile", "FORTRESS");
        System.setProperty("aegisj.native.requireForFortress", "true");
        String fortress;
        try {
            AegisRuntime.requireNativeForFortress();
            fortress = "PASS (native present)";
        } catch (IllegalStateException e) {
            fortress = "FAIL-FAST: " + e.getMessage();
        }
        System.out.println("requireNativeForFortress=" + fortress);

        // Restore defaults.
        CipherKit.configureNativeFeatures(true, false, false);
    }

    private static byte[] key(Method m, boolean root, boolean bootstrap, boolean vm)
            throws Exception {
        CipherKit.configureNativeFeatures(root, bootstrap, vm);
        return (byte[]) m.invoke(null, SEED, OWNER, 2);
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xFF));
        return sb.toString();
    }
}
