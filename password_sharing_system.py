import tkinter as tk
from tkinter import ttk, messagebox
import secrets
import hashlib
from shamir_secret_sharing import ShamirSecretSharing
import json
import os
import base64

class PasswordSharingSystem:
    def __init__(self):
        self.sss = ShamirSecretSharing(prime=2**521 - 1)
        self.password_data = {}
        self.shares = []  # Store the generated shares
        self.load_password_data()

    def generate_password(self):
        """Generate a secure random password"""
        password_bytes = secrets.token_bytes(32)
        password_b64 = base64.b64encode(password_bytes).decode('utf-8')
        self.password_data = {
            'password_b64': password_b64,
            'byte_length': len(password_bytes)
        }
        self.save_password_data()
        return password_b64

    def share_password(self, password_b64, num_shares, threshold):
        """Split password into shares"""
        # Decode base64 to bytes, then to int
        password_bytes = base64.b64decode(password_b64)
        password_int = int.from_bytes(password_bytes, 'big')
        shares = self.sss.share_secret(password_int, num_shares, threshold)
        self.shares = shares  # Store the shares
        return shares

    def reconstruct_password(self, shares):
        """Reconstruct password from shares"""
        password_int = self.sss.reconstruct_secret(shares)
        byte_length = self.password_data.get('byte_length', 32)
        password_bytes = password_int.to_bytes(byte_length, 'big')
        password_b64 = base64.b64encode(password_bytes).decode('utf-8')
        return password_b64

    def save_password_data(self):
        """Save password data to file"""
        with open('password_data.json', 'w') as f:
            json.dump(self.password_data, f)

    def load_password_data(self):
        """Load password data from file"""
        if os.path.exists('password_data.json'):
            with open('password_data.json', 'r') as f:
                self.password_data = json.load(f)

class PasswordSharingGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Password Sharing System")
        self.password_sharing = PasswordSharingSystem()
        self.setup_gui()

    def setup_gui(self):
        # Create main frame
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))

        # Password Generation Section
        ttk.Label(main_frame, text="Step 1: Generate Password", font=('Helvetica', 12, 'bold')).grid(row=0, column=0, columnspan=2, pady=10)
        
        ttk.Button(main_frame, text="Generate New Password", command=self.generate_password).grid(row=1, column=0, columnspan=2, pady=5)

        # Password Display Section
        ttk.Label(main_frame, text="Generated Password", font=('Helvetica', 12, 'bold')).grid(row=2, column=0, columnspan=2, pady=10)
        
        self.password_display = tk.Text(main_frame, height=3, width=50)
        self.password_display.grid(row=3, column=0, columnspan=2, pady=5)

        # Secret Sharing Section
        ttk.Label(main_frame, text="Step 2: Split Password", font=('Helvetica', 12, 'bold')).grid(row=4, column=0, columnspan=2, pady=10)
        
        ttk.Label(main_frame, text="Number of Shares:").grid(row=5, column=0, pady=5)
        self.num_shares = ttk.Entry(main_frame)
        self.num_shares.grid(row=5, column=1, pady=5)
        self.num_shares.insert(0, "5")

        ttk.Label(main_frame, text="Threshold:").grid(row=6, column=0, pady=5)
        self.threshold = ttk.Entry(main_frame)
        self.threshold.grid(row=6, column=1, pady=5)
        self.threshold.insert(0, "3")

        ttk.Button(main_frame, text="Split Password", command=self.split_password).grid(row=7, column=0, columnspan=2, pady=5)

        # Share Display Section
        ttk.Label(main_frame, text="Generated Shares", font=('Helvetica', 12, 'bold')).grid(row=8, column=0, columnspan=2, pady=10)
        
        self.shares_text = tk.Text(main_frame, height=10, width=50)
        self.shares_text.grid(row=9, column=0, columnspan=2, pady=5)

        # Share Input Section
        ttk.Label(main_frame, text="Step 3: Reconstruct Password", font=('Helvetica', 12, 'bold')).grid(row=10, column=0, columnspan=2, pady=10)
        
        ttk.Label(main_frame, text="Enter Shares (one per line):").grid(row=11, column=0, columnspan=2, pady=5)
        
        self.shares_input = tk.Text(main_frame, height=5, width=50)
        self.shares_input.grid(row=12, column=0, columnspan=2, pady=5)

        ttk.Button(main_frame, text="Reconstruct Password", command=self.reconstruct_password).grid(row=13, column=0, columnspan=2, pady=5)

        # Password Info Display
        ttk.Label(main_frame, text="Reconstructed Password", font=('Helvetica', 12, 'bold')).grid(row=14, column=0, columnspan=2, pady=10)
        
        self.password_info = tk.Text(main_frame, height=5, width=50)
        self.password_info.grid(row=15, column=0, columnspan=2, pady=5)

    def generate_password(self):
        password = self.password_sharing.generate_password()
        self.display_generated_password(password)
        messagebox.showinfo("Success", "New password generated successfully!\n\nNow proceed to Step 2 to split the password into shares.")

    def display_generated_password(self, password):
        self.password_display.delete(1.0, tk.END)
        self.password_display.insert(tk.END, f"Generated Password:\n")
        self.password_display.insert(tk.END, f"{password}\n")
        self.password_display.tag_configure("highlight", foreground="blue", font=('Helvetica', 12, 'bold'))
        self.password_display.tag_add("highlight", "2.0", "3.0")

    def split_password(self):
        if not self.password_sharing.password_data:
            messagebox.showerror("Error", "Please generate a password first (Step 1)!")
            return

        try:
            num_shares = int(self.num_shares.get())
            threshold = int(self.threshold.get())
            
            if threshold > num_shares:
                messagebox.showerror("Error", "Threshold cannot be greater than number of shares!")
                return

            shares = self.password_sharing.share_password(
                self.password_sharing.password_data['password_b64'],
                num_shares,
                threshold
            )
            
            # Display shares
            self.shares_text.delete(1.0, tk.END)
            for i, share in enumerate(shares, 1):
                self.shares_text.insert(tk.END, f"Share {i}: {share}\n")
            
            messagebox.showinfo("Success", f"Password split into {num_shares} shares successfully!\n\nYou need at least {threshold} shares to reconstruct the password.\n\nProceed to Step 3 to test reconstruction.")
        except ValueError:
            messagebox.showerror("Error", "Please enter valid numbers for shares and threshold!")

    def reconstruct_password(self):
        try:
            shares_text = self.shares_input.get(1.0, tk.END).strip()
            if not shares_text:
                messagebox.showerror("Error", "Please enter shares!")
                return

            # Parse shares from input
            shares = []
            seen_shares = set()  # To track unique shares
            for line in shares_text.split('\n'):
                if line.strip():
                    try:
                        x, y = map(int, line.strip().split(','))
                        share = (x, y)
                        if share in seen_shares:
                            messagebox.showerror("Error", f"Duplicate share detected: {share}\nEach share must be unique!")
                            return
                        seen_shares.add(share)
                        shares.append(share)
                    except ValueError:
                        messagebox.showerror("Error", f"Invalid share format: {line.strip()}\nPlease use format: x,y")
                        return

            if not shares:
                messagebox.showerror("Error", "No valid shares found!")
                return

            # Get the threshold from the input field
            try:
                threshold = int(self.threshold.get())
            except ValueError:
                messagebox.showerror("Error", "Invalid threshold value!")
                return

            # Check if we have enough shares
            if len(shares) < threshold:
                messagebox.showerror("Error", f"Not enough shares! Need at least {threshold} shares, but got {len(shares)}")
                return

            # Reconstruct password
            password = self.password_sharing.reconstruct_password(shares)
            self.display_password_info(password)
            
            # Show password in a separate message box
            messagebox.showinfo("Reconstructed Password", f"The reconstructed password is:\n\n{password}")
        except Exception as e:
            messagebox.showerror("Error", f"Error reconstructing password: {str(e)}")

    def display_password_info(self, password):
        self.password_info.delete(1.0, tk.END)
        self.password_info.insert(tk.END, f"RECONSTRUCTED PASSWORD:\n")
        self.password_info.insert(tk.END, f"------------------------\n")
        self.password_info.insert(tk.END, f"{password}\n")
        self.password_info.insert(tk.END, f"------------------------\n")
        self.password_info.insert(tk.END, f"Length: {len(password)} characters\n")
        self.password_info.insert(tk.END, f"Security Level: High (32-byte random)\n")
        # Make the password visible and highlight it
        self.password_info.config(state='normal')
        self.password_info.tag_configure("highlight", foreground="blue", font=('Helvetica', 12, 'bold'))
        self.password_info.tag_add("highlight", "3.0", "4.0")

def main():
    root = tk.Tk()
    app = PasswordSharingGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main() 