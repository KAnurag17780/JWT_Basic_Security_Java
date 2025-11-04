package com.anurag.security.config;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import java.security.Key;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

import static io.jsonwebtoken.Jwts.parser;
@Service
public class JwtService {
/*
>Extracting the username/email from the token
>Extracting claims (metadata) from the token
>Getting the signing key to verify the token’s signature
>>It does not (in this version) generate tokens yet — just validates and reads them.*/

    private static final String SECRET_KEY  = "6e22453295e4332552ad81299493178120008aaed8e50aa7d7b9dd1c63242df5";

    public String extractUsername(String token) {
        return extractClaims(token , Claims::getSubject);
    }

    public <T> T extractClaims(String token , Function<Claims , T > claimsResolver)
    {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);  //“Apply the function Claims::getSubject to the claims object.”
    }

    public  String generateToken(UserDetails userDetails) {
        return generateToken(new HashMap<>() , userDetails);
    }

    // Generating token
    public String generateToken(
            Map<String  , Object> extractClaims ,
            UserDetails userDetails
    ){
        return Jwts
                .builder()
                .setClaims(extractClaims)
                .setSubject(userDetails.getUsername())
                .setIssuedAt(new Date(System.currentTimeMillis()))
                .setExpiration(new Date(System.currentTimeMillis() + 1000 * 60 * 24))
                .signWith(getSignInKey() , SignatureAlgorithm.HS256)
                .compact();
    }

    // Token validation
    public boolean isTokenValid(String token , UserDetails userDetails) {
        final String username = extractUsername(token) ;
        return (username.equals(userDetails.getUsername())) && !isTokenExpired(token);
    }

    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    private Date extractExpiration(String token) {
        return extractClaims(token , Claims::getExpiration);
    }

    private Claims extractAllClaims(String token)
    {
        return Jwts
                .parser()
                .setSigningKey(getSignInKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();

    }

    private Key getSignInKey() {
        byte[] keysBytes = Decoders.BASE64.decode(SECRET_KEY);
        return Keys.hmacShaKeyFor(keysBytes);
    }

}
