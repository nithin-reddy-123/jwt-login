package dev.thumnithin.jwtlogin.service;

import dev.thumnithin.jwtlogin.entity.User;
import dev.thumnithin.jwtlogin.repository.UserRepository;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class UserService {
    private final UserRepository userRepository;
    public UserService(UserRepository userRepository)
    {
        this.userRepository=userRepository;
    }
    public User createUser(User user) {
        return userRepository.save(user);
    }
    public List<User>getUsers()
    {
        return userRepository.findAll();
    }
    public User getUserById(Long id)
    {
        return userRepository.findById(id).orElseThrow(()->new RuntimeException("User not found."));
    }
}
