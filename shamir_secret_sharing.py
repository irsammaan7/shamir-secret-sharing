import secrets
from typing import List, Tuple
import numpy as np

class ShamirSecretSharing:
    def __init__(self, prime: int = 2**31 - 1):
        """
        Initialize Shamir's Secret Sharing with a prime number.
        Default prime is 2^31 - 1 (Mersenne prime)
        """
        self.prime = prime

    def _generate_polynomial(self, secret: int, degree: int) -> List[int]:
        """
        Generate a random polynomial of given degree with the secret as the constant term.
        """
        coefficients = [secret] + [secrets.randbelow(self.prime) for _ in range(degree)]
        return coefficients

    def _evaluate_polynomial(self, coefficients: List[int], x: int) -> int:
        """
        Evaluate the polynomial at point x using Horner's method.
        """
        result = 0
        for coef in reversed(coefficients):
            result = (result * x + coef) % self.prime
        return result

    def share_secret(self, secret: int, num_shares: int, threshold: int) -> List[Tuple[int, int]]:
        """
        Split a secret into n shares where k shares are needed to reconstruct.
        
        Args:
            secret: The secret to share
            num_shares: Number of shares to generate
            threshold: Minimum number of shares needed to reconstruct
            
        Returns:
            List of (x, y) coordinates representing the shares
        """
        if not (1 <= threshold <= num_shares) or num_shares < 1:
            raise ValueError("Threshold and share count must satisfy 1 <= k <= n")
        
        # Generate random polynomial
        coefficients = self._generate_polynomial(secret, threshold - 1)
        
        # Generate shares
        shares = []
        for i in range(1, num_shares + 1):
            x = i
            y = self._evaluate_polynomial(coefficients, x)
            shares.append((x, y))
        
        return shares

    def reconstruct_secret(self, shares: List[Tuple[int, int]]) -> int:
        """
        Reconstruct the secret from a list of shares using Lagrange interpolation (mod prime).
        """
        if not shares:
            raise ValueError("No shares provided")
        secret = 0
        for j, (xj, yj) in enumerate(shares):
            num, den = 1, 1
            for m, (xm, _) in enumerate(shares):
                if m != j:
                    num = (num * (-xm)) % self.prime
                    den = (den * (xj - xm)) % self.prime
            lagrange_coeff = num * pow(den, -1, self.prime)
            secret = (self.prime + secret + (yj * lagrange_coeff)) % self.prime
        return secret

# Example usage
if __name__ == "__main__":
    # Create an instance of ShamirSecretSharing
    sss = ShamirSecretSharing()
    
    # Example secret
    secret = 12345
    
    # Split the secret into 5 shares with threshold 3
    shares = sss.share_secret(secret, num_shares=5, threshold=3)
    print(f"Generated shares: {shares}")
    
    # Reconstruct the secret using 3 shares
    reconstructed_secret = sss.reconstruct_secret(shares[:3])
    print(f"Original secret: {secret}")
    print(f"Reconstructed secret: {reconstructed_secret}") 