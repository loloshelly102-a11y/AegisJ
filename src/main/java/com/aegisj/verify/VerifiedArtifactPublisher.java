package com.aegisj.verify;

import com.aegisj.core.AegisException;

import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

public final class VerifiedArtifactPublisher {

    private VerifiedArtifactPublisher() {
    }

    public static BytecodeVerifier.Result publish(Path candidate, Path output) throws AegisException {
        BytecodeVerifier.Result verification = BytecodeVerifier.verify(candidate);
        if (!verification.ok()) return verification;

        Path source = candidate.toAbsolutePath().normalize();
        Path target = output.toAbsolutePath().normalize();
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            throw new AegisException("Atomic publication is unsupported for " + target, e);
        } catch (java.io.IOException e) {
            throw new AegisException("Cannot publish verified artifact to " + target, e);
        }
        return verification;
    }
}
