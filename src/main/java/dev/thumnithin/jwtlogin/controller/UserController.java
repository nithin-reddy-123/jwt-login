package dev.thumnithin.jwtlogin.controller;

import dev.thumnithin.jwtlogin.dto.LoginDto;
import dev.thumnithin.jwtlogin.dto.RegisterDto;
import dev.thumnithin.jwtlogin.entity.Role;
import dev.thumnithin.jwtlogin.entity.User;
import dev.thumnithin.jwtlogin.service.JwtService;
import dev.thumnithin.jwtlogin.service.UserService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.Collection;
import java.util.List;
import java.util.Map;

@RestController
@Slf4j
public class UserController {

    private final UserService userService;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;
    private final PasswordEncoder passwordEncoder;

    public UserController(UserService userService, JwtService jwtService, AuthenticationManager authenticationManager, PasswordEncoder passwordEncoder) {
        this.userService = userService;
        this.jwtService = jwtService;
        this.authenticationManager = authenticationManager;
        this.passwordEncoder = passwordEncoder;
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginDto loginDto) {
        try {
            //controller → AuthenticationManager → DaoAuthenticationProvider → UserDetailsService → DB
            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(loginDto.emailId(), loginDto.password())
            );
            UserDetails userDetails = (UserDetails) authentication.getPrincipal();
            assert userDetails != null;
            String jwt = jwtService.generateToken(userDetails);
            return ResponseEntity.ok(Map.of(
                    "message", "Login successful",
                    "jwt", jwt
            ));

        } catch (BadCredentialsException ex) {
            System.out.println("Authentication failed for user: "+ ex.getMessage());
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "Invalid email or password"));
        }
    }

    @PostMapping("/user/register")
    public ResponseEntity<String>userRegister(@RequestBody RegisterDto registerDto) {

        User user = new User();
        user.setFirstName(registerDto.firstName());
        user.setLastName(registerDto.lastName());
        user.setEmailId(registerDto.emailId());
        user.setPassword(passwordEncoder.encode(registerDto.password()));
        user.setRole(Role.USER);
        userService.createUser(user);

        return ResponseEntity.ok("User registered successfully!");
    }

    @PostMapping("/admin/register")
    public ResponseEntity<String>adminRegister(@RequestBody RegisterDto registerDto) {

        User user = new User();
        user.setFirstName(registerDto.firstName());
        user.setLastName(registerDto.lastName());
        user.setEmailId(registerDto.emailId());
        user.setPassword(passwordEncoder.encode(registerDto.password()));
        user.setRole(Role.ADMIN);
        userService.createUser(user);

        return ResponseEntity.ok("Admin registered successfully!");
    }
    @GetMapping("/users")
    public ResponseEntity<List<User>>getUsers()
    {
        return ResponseEntity.ok(userService.getUsers());
    }

    @GetMapping("/users/{id}")
    public ResponseEntity<User> getUserById(@PathVariable("id") Long userId)
    {
        return ResponseEntity.ok(userService.getUserById(userId));
    }

    @GetMapping("/admin/hello")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<String> adminHello() {
        return ResponseEntity.ok("Hello, Admin! ");
    }

    @GetMapping("/user/hello")
    @PreAuthorize("hasRole('USER')")
    public ResponseEntity<String> userHello() {
        return ResponseEntity.ok("Hello, User!");
    }
    @GetMapping("/me")
    public Collection<? extends GrantedAuthority> test(Authentication auth) {
        return auth.getAuthorities();
    }
}
