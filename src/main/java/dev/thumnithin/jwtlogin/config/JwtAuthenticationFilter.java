package dev.thumnithin.jwtlogin.config;

import dev.thumnithin.jwtlogin.service.CustomUserDetailsService;
import dev.thumnithin.jwtlogin.service.JwtService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final CustomUserDetailsService userDetailsService;

    public JwtAuthenticationFilter(JwtService jwtService, CustomUserDetailsService userDetailsService) {
        this.jwtService = jwtService;
        this.userDetailsService = userDetailsService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, @NonNull HttpServletResponse response,@NonNull FilterChain filterChain) throws ServletException, IOException {

        String authHeader = request.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String jwt = authHeader.substring(7);
            String emailId = jwtService.extractUsername(jwt);
            if (emailId != null && SecurityContextHolder.getContext().getAuthentication() == null) {
                //SecurityContextHolder is central storage in Spring Security where the framework keeps information about the currently authenticated user.
                UserDetails userDetails = userDetailsService.loadUserByUsername(emailId);
                if (jwtService.isTokenValid(jwt, userDetails)) {
                    //UsernamePasswordAuthenticationToken is Spring Security’s standard object for representing username + password authentication.
                    UsernamePasswordAuthenticationToken authenticationToken =
                            new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());
                    SecurityContextHolder.getContext().setAuthentication(authenticationToken);
                }
            }
        }
        //Spring Security says i'm done, now pass the request to next filter in the chain.
        filterChain.doFilter(request, response);
    }
}
