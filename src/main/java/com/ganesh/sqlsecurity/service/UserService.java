package com.ganesh.sqlsecurity.service;

import java.util.Optional;

import com.ganesh.sqlsecurity.entity.User;
import com.ganesh.sqlsecurity.repository.UserRepository;
import com.ganesh.sqlsecurity.security.AesEncryptionService;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AesEncryptionService aesEncryptionService;

    public UserService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            AesEncryptionService aesEncryptionService) {

        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.aesEncryptionService = aesEncryptionService;
    }

    public User registerUser(User user) {

        if (userRepository.existsByEmail(user.getEmail())) {
            throw new RuntimeException("Email already registered");
        }

        // Password → BCrypt hash
        user.setPassword(
                passwordEncoder.encode(user.getPassword())
        );

        // Phone → AES-256 encryption
        if (user.getPhone() != null &&
                !user.getPhone().isEmpty()) {

            user.setPhone(
                    aesEncryptionService.encrypt(user.getPhone())
            );
        }

        return userRepository.save(user);
    }

    public Optional<User> findByEmail(String email) {
        return userRepository.findByEmail(email);
    }

    public boolean checkPassword(
            String rawPassword,
            String encodedPassword) {

        return passwordEncoder.matches(
                rawPassword,
                encodedPassword
        );
    }
}
