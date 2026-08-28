package com.ganesh.sqlsecurity.security;

import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class CapabilityCodeService {

    private final SecureRandom secureRandom = new SecureRandom();

    private final Map<String, String> capabilityCodes =
            new ConcurrentHashMap<>();

    public String generateCapabilityCode(String userEmail) {

        byte[] randomBytes = new byte[32];
        secureRandom.nextBytes(randomBytes);

        StringBuilder code = new StringBuilder();

        for (byte b : randomBytes) {
            code.append(String.format("%02x", b));
        }

        capabilityCodes.put(userEmail, code.toString());

        return code.toString();
    }

    public boolean validateCapabilityCode(
            String userEmail,
            String capabilityCode) {

        if (userEmail == null || capabilityCode == null) {
            return false;
        }

        String storedCode = capabilityCodes.get(userEmail);

        return storedCode != null &&
                storedCode.equals(capabilityCode);
    }

    public void revokeCapabilityCode(String userEmail) {

        capabilityCodes.remove(userEmail);
    }
}
