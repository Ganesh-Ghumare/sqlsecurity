package com.ganesh.sqlsecurity.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "security_events")
public class SecurityEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private String eventType;

    private String endpoint;

    @Column(columnDefinition = "TEXT")
    private String attemptedInput;

    @Column(nullable = false)
    private String actionTaken;

    private LocalDateTime eventTime;

    public SecurityEvent() {
    }

    public SecurityEvent(String eventType, String endpoint,
                         String attemptedInput, String actionTaken) {
        this.eventType = eventType;
        this.endpoint = endpoint;
        this.attemptedInput = attemptedInput;
        this.actionTaken = actionTaken;
        this.eventTime = LocalDateTime.now();
    }

    public Long getId() {
        return id;
    }

    public String getEventType() {
        return eventType;
    }

    public String getEndpoint() {
        return endpoint;
    }

    public String getAttemptedInput() {
        return attemptedInput;
    }

    public String getActionTaken() {
        return actionTaken;
    }

    public LocalDateTime getEventTime() {
        return eventTime;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public void setEventType(String eventType) {
        this.eventType = eventType;
    }

    public void setEndpoint(String endpoint) {
        this.endpoint = endpoint;
    }

    public void setAttemptedInput(String attemptedInput) {
        this.attemptedInput = attemptedInput;
    }

    public void setActionTaken(String actionTaken) {
        this.actionTaken = actionTaken;
    }

    public void setEventTime(LocalDateTime eventTime) {
        this.eventTime = eventTime;
    }
}