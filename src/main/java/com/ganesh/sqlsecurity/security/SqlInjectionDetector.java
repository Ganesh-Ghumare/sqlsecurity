package com.ganesh.sqlsecurity.security;

import org.springframework.stereotype.Component;

import java.util.Locale;
import java.util.regex.Pattern;

@Component
public class SqlInjectionDetector {

    private static final Pattern[] SQL_PATTERNS = {

        Pattern.compile("\\bunion\\s+select\\b", Pattern.CASE_INSENSITIVE),

        Pattern.compile("\\bor\\s+['\"]?\\d+['\"]?\\s*=\\s*['\"]?\\d+",
                Pattern.CASE_INSENSITIVE),

        Pattern.compile("\\band\\s+['\"]?\\d+['\"]?\\s*=\\s*['\"]?\\d+",
                Pattern.CASE_INSENSITIVE),

        Pattern.compile("--", Pattern.CASE_INSENSITIVE),

        Pattern.compile("/\\*", Pattern.CASE_INSENSITIVE),

        Pattern.compile("\\*/", Pattern.CASE_INSENSITIVE),

        Pattern.compile("\\bdrop\\s+table\\b", Pattern.CASE_INSENSITIVE),

        Pattern.compile("\\bdelete\\s+from\\b", Pattern.CASE_INSENSITIVE),

        Pattern.compile("\\binsert\\s+into\\b", Pattern.CASE_INSENSITIVE)
    };

    public boolean isSuspicious(String input) {

        if (input == null || input.isBlank()) {
            return false;
        }

        String normalizedInput = input
                .toLowerCase(Locale.ROOT)
                .trim();

        for (Pattern pattern : SQL_PATTERNS) {
            if (pattern.matcher(normalizedInput).find()) {
                return true;
            }
        }

        return false;
    }
}