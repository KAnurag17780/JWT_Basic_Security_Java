package com.anurag.security.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.antlr.v4.runtime.misc.NotNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
@Component
@RequiredArgsConstructor
public class JWTAuthenticationFilter extends OncePerRequestFilter {
 /*It sits between the client request and your secured endpoints — its job is to:
>Read the JWT token from the Authorization header.
>Validate the token (check signature, expiration, etc.).
>Extract the username/email.
>Load the user details.
>If valid, tell Spring Security “this user is authenticated”.
>> Sets authentication in SecurityContext
*/

    private final JwtService jwtService; //is your utility class for handling tokens (creation, validation, username extraction).

    private  final UserDetailsService userDetailsService;

    @Override
    protected void doFilterInternal(
          @NotNull HttpServletRequest request,
          @NotNull  HttpServletResponse response,
          @NotNull  FilterChain filterChain
    ) throws ServletException, IOException {

        final String authHeader =  request.getHeader("Authorization");  // example Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
        final String jwt ;
        final String userEmail;

        if(authHeader == null || !authHeader.startsWith("Bearer ")){ // failed to get auth token
            filterChain.doFilter(request, response); //when your filter has done its job and you want to pass control to the next filter.
            return;
        }

        jwt = authHeader.substring(7);
        userEmail = jwtService.extractUsername(jwt); // todo extract the userEmail from JWT token  // need to create a class for this

        if(userEmail != null && SecurityContextHolder.getContext().getAuthentication() == null)
        {
            UserDetails userDetails = this.userDetailsService.loadUserByUsername(userEmail);
            if(jwtService.isTokenValid(jwt ,userDetails))
            {
                //??????
                UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                        userDetails,
                        null,
                        userDetails.getAuthorities()
                );
                authToken.setDetails(
                        new WebAuthenticationDetailsSource().buildDetails(request)
                );
                SecurityContextHolder.getContext().setAuthentication(authToken);
            }
            filterChain.doFilter(request , response);

        }

    }
}
