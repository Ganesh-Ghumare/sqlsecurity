package com.ganesh.sqlsecurity.repository;

import com.ganesh.sqlsecurity.entity.SecurityEvent;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SecurityEventRepository
        extends JpaRepository<SecurityEvent, Long> {
}