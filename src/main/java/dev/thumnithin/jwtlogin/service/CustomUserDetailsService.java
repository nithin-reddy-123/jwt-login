package dev.thumnithin.jwtlogin.service;

import dev.thumnithin.jwtlogin.entity.User;
import dev.thumnithin.jwtlogin.repository.UserRepository;
import lombok.NonNull;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.Collections;

@Service
@Slf4j
public class CustomUserDetailsService implements UserDetailsService {
    private final UserRepository userRepository;

    public CustomUserDetailsService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    @NonNull
    public UserDetails loadUserByUsername(@NonNull String emailId) throws UsernameNotFoundException {
        User user = userRepository.findByEmailId(emailId).orElseThrow(()->new UsernameNotFoundException("User not found"));
        System.out.println("User found: "+ user.getEmailId()+" "+user.getPassword());
        return new org.springframework.security.core.userdetails.User(
                user.getEmailId(),user.getPassword(), Collections.emptyList());
    }
}
