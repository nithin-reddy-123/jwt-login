package dev.thumnithin.jwtlogin.dto;

import dev.thumnithin.jwtlogin.entity.Role;

public record UserDto(Long id, String firstName, String lastName, String emailId, Role role) { }
