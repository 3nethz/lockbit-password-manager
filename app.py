import customtkinter as ctk
from vault import Vault
from pathlib import Path
from password_manager import PasswordManager
from CTkMessagebox import CTkMessagebox
import pyperclip
from password_record import PasswordRecord
from typing import Optional


class PasswordManagerApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Password Manager")
        self.geometry("800x600")
        
        # Professional color scheme
        self.primary_color = "#2b2b2b"      # Muted dark gray
        self.secondary_color = "#3b3b3b"    # Muted medium gray
        self.accent_color = "#5c5c5c"       # Muted gray accent
        self.success_color = "#4a6b4a"      # Muted olive green
        self.danger_color = "#8b4a4a"       # Muted brick red
        self.text_color = "#d1d1d1"         # Soft light gray text
        self.bg_color = "#1e1e1e"           # Soft dark background
        self.button_hover = "#4a4a4a"       # Slightly lighter gray for hover
        
        # Configure app appearance
        ctk.set_appearance_mode("dark")
        self.configure(fg_color=self.bg_color)
        
        self.vault: Optional[Vault] = None
        self.password_manager: Optional[PasswordManager] = None
        
        # Show login screen first
        self.show_login_screen()
    
    def show_login_screen(self) -> None:
        # Clear existing widgets
        for widget in self.winfo_children():
            widget.destroy()
        
        # Create frame for login
        login_frame = ctk.CTkFrame(self, fg_color=self.bg_color)
        login_frame.pack(pady=50, padx=50, fill="both", expand=True)
        
        # Title
        title = ctk.CTkLabel(
            login_frame, 
            text="Password Manager", 
            font=("Segoe UI", 32, "bold"),
            text_color=self.accent_color
        )
        title.pack(pady=20)
        
        # Vault name input
        vault_label = ctk.CTkLabel(
            login_frame, 
            text="Vault Name:",
            font=("Segoe UI", 16),
            text_color=self.text_color
        )
        vault_label.pack(pady=5)
        
        self.vault_name_entry = ctk.CTkEntry(
            login_frame, 
            width=300,
            font=("Segoe UI", 16),
            fg_color=self.secondary_color,
            border_color=self.accent_color,
            border_width=2,
            text_color=self.text_color
        )
        self.vault_name_entry.pack(pady=5)
        
        # Master password input
        password_label = ctk.CTkLabel(
            login_frame, 
            text="Master Password:",
            font=("Segoe UI", 16),
            text_color=self.text_color
        )
        password_label.pack(pady=5)
        
        self.master_password_entry = ctk.CTkEntry(
            login_frame, 
            width=300, 
            show="*",
            font=("Segoe UI", 16),
            fg_color=self.secondary_color,
            border_color=self.accent_color,
            border_width=2,
            text_color=self.text_color
        )
        self.master_password_entry.pack(pady=5)
        
        # Buttons
        button_frame = ctk.CTkFrame(login_frame, fg_color=self.bg_color)
        button_frame.pack(pady=20)
        
        create_btn = ctk.CTkButton(
            button_frame, 
            text="Create Vault",
            font=("Segoe UI", 15, "bold"),
            fg_color=self.success_color,
            hover_color="#21904d",
            border_color="#1e6e42",
            border_width=2,
            command=self.create_vault
        )
        create_btn.pack(side="left", padx=10)
        
        unlock_btn = ctk.CTkButton(
            button_frame, 
            text="Unlock Vault",
            font=("Segoe UI", 15, "bold"),
            fg_color=self.accent_color,
            hover_color=self.button_hover,
            border_color="#2980b9",
            border_width=2,
            command=self.unlock_vault
        )
        unlock_btn.pack(side="left", padx=10)

    def create_vault(self) -> None:
        vault_name = self.vault_name_entry.get().strip()
        password = self.master_password_entry.get().strip()
        
        # Validate that vault name and password are not empty
        if not vault_name:
            self.show_error("Vault name cannot be empty!")
            return
        
        if not password:
            self.show_error("Master password cannot be empty!")
            return
        
        try:
            self.vault = Vault(vault_name)
            self.vault.create(password)
            # Unlock the vault after creation
            if self.vault.unlock(password):
                self.password_manager = PasswordManager(self.vault)
                self.show_success(f"Vault '{vault_name}' created successfully!")
                self.show_main_screen()
            else:
                self.show_error("Failed to unlock newly created vault!")
        except ValueError as e:
            self.show_error(str(e))

    def unlock_vault(self) -> None:
        vault_name = self.vault_name_entry.get()
        password = self.master_password_entry.get()
        vault_path = Path("vaults") / f"{vault_name}.json"
        
        if not vault_path.exists():
            self.show_error(f"Vault '{vault_name}' not found!")
            return
        
        # Vault exists - load it
        self.vault = Vault(vault_name)
        self.vault.load(vault_path)
        
        if self.vault.unlock(password):
            self.password_manager = PasswordManager(self.vault)
            self.show_main_screen()
        else:
            self.show_error("Incorrect password!")

    def show_error(self, message: str) -> None:
        CTkMessagebox(title="Error", message=message, icon="cancel")

    def show_success(self, message: str) -> None:
        CTkMessagebox(title="Success", message=message, icon="check")
        
    def show_main_screen(self) -> None:
        # Clear login screen
        for widget in self.winfo_children():
            widget.destroy()
        
        # Top bar with title and lock button
        top_frame = ctk.CTkFrame(self, fg_color=self.secondary_color, corner_radius=8)
        top_frame.pack(fill="x", padx=10, pady=10)
        
        title = ctk.CTkLabel(
            top_frame, 
            text=f"Vault: {self.vault.name}",
            font=("Segoe UI", 22, "bold"),
            text_color=self.accent_color
        )
        title.pack(side="left", padx=10, pady=10)
        
        lock_btn = ctk.CTkButton(
            top_frame, 
            text="Lock", 
            font=("Segoe UI", 15, "bold"),
            fg_color=self.danger_color,
            hover_color="#c0392b",
            border_color="#a93226",
            border_width=2,
            command=self.lock_vault
        )
        lock_btn.pack(side="right", padx=10, pady=10)
        
        # Search bar
        search_frame = ctk.CTkFrame(self, fg_color=self.bg_color)
        search_frame.pack(fill="x", padx=10, pady=5)
        
        self.search_entry = ctk.CTkEntry(
            search_frame, 
            placeholder_text="Search passwords...",
            font=("Segoe UI", 15),
            fg_color=self.secondary_color,
            border_color=self.accent_color,
            border_width=1,
            text_color=self.text_color
        )
        self.search_entry.pack(side="left", fill="x", expand=True, padx=5)
        
        search_btn = ctk.CTkButton(
            search_frame, 
            text="Search",
            font=("Segoe UI", 15, "bold"),
            fg_color=self.accent_color,
            hover_color=self.button_hover,
            border_color="#2980b9",
            border_width=2,
            command=self.search_passwords
        )
        search_btn.pack(side="left", padx=5)
        
        # Password list (scrollable)
        self.password_list_frame = ctk.CTkScrollableFrame(
            self,
            fg_color=self.bg_color,
            label_text="Saved Passwords",
            label_text_color=self.accent_color,
            label_font=("Segoe UI", 17, "bold")
        )
        self.password_list_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Action buttons
        button_frame = ctk.CTkFrame(self, fg_color=self.bg_color)
        button_frame.pack(fill="x", padx=10, pady=10)
        
        add_btn = ctk.CTkButton(
            button_frame, 
            text="Add Password",
            font=("Segoe UI", 15, "bold"),
            fg_color=self.success_color,
            hover_color="#21904d",
            border_color="#1e6e42",
            border_width=2,
            command=self.add_password_dialog
        )
        add_btn.pack(side="left", padx=5)
        
        # Load all passwords initially
        self.load_passwords()

    def load_passwords(self) -> None:
        # Clear existing
        for widget in self.password_list_frame.winfo_children():
            widget.destroy()
        
        # Get all passwords
        passwords = self.password_manager.get_all_passwords()
        
        # Display each password
        for password in passwords:
            self._create_password_row(password)

    def _create_password_row(self, password) -> None:
        """Create a row widget for a password record."""
        # Create a frame for this password
        pass_frame = ctk.CTkFrame(
            self.password_list_frame,
            fg_color=self.secondary_color,
            corner_radius=6,
            border_color=self.primary_color,
            border_width=1
        )
        pass_frame.pack(fill="x", padx=5, pady=5)
        
        # Show title and username
        title_label = ctk.CTkLabel(
            pass_frame, 
            text=password.title, 
            font=("Segoe UI", 17, "bold"),
            text_color=self.accent_color
        )
        title_label.pack(side="left", padx=10, pady=8)
        
        username_label = ctk.CTkLabel(
            pass_frame, 
            text=password.username,
            font=("Segoe UI", 15),
            text_color=self.text_color
        )
        username_label.pack(side="left", padx=10)
        
        # Action buttons
        view_btn = ctk.CTkButton(
            pass_frame, 
            text="View", 
            width=60,
            font=("Segoe UI", 14, "bold"),
            fg_color=self.accent_color,
            hover_color=self.button_hover,
            border_color="#2980b9",
            border_width=1,
            command=lambda p=password: self.view_password(p)
        )
        view_btn.pack(side="right", padx=5, pady=8)
        
        edit_btn = ctk.CTkButton(
            pass_frame, 
            text="Edit", 
            width=60,
            font=("Segoe UI", 14, "bold"),
            fg_color="#9b59b6",
            hover_color="#8e44ad",
            border_color="#7d3c98",
            border_width=1,
            command=lambda p=password: self.edit_password(p)
        )
        edit_btn.pack(side="right", padx=5, pady=8)
        
        delete_btn = ctk.CTkButton(
            pass_frame, 
            text="Delete", 
            width=60,
            font=("Segoe UI", 14, "bold"),
            fg_color=self.danger_color,
            hover_color="#c0392b",
            border_color="#a93226",
            border_width=1,
            command=lambda p=password: self.delete_password(p)
        )
        delete_btn.pack(side="right", padx=5, pady=8)

    def view_password(self, password_record) -> None:
        # Create popup window
        view_window = ctk.CTkToplevel(self)
        view_window.title(f"View: {password_record.title}")
        view_window.configure(fg_color=self.bg_color)
        view_window.transient(self)
        view_window.grab_set()
        view_window.protocol("WM_DELETE_WINDOW", view_window.destroy)
        view_window.focus_set()
        
        # Create frame for content (no scrolling needed - will auto-size)
        content_frame = ctk.CTkFrame(view_window, fg_color=self.secondary_color, corner_radius=8)
        content_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Title
        title_label = ctk.CTkLabel(
            content_frame, 
            text="Title:",
            font=("Segoe UI", 15, "bold"),
            text_color=self.accent_color
        )
        title_label.pack(pady=5)
        title_value = ctk.CTkLabel(
            content_frame, 
            text=password_record.title,
            font=("Segoe UI", 16, "bold"),
            text_color=self.text_color
        )
        title_value.pack(pady=5)
        
        # Username
        username_label = ctk.CTkLabel(
            content_frame, 
            text="Username:",
            font=("Segoe UI", 15, "bold"),
            text_color=self.accent_color
        )
        username_label.pack(pady=5)
        username_value = ctk.CTkLabel(
            content_frame, 
            text=password_record.username,
            font=("Segoe UI", 15),
            text_color=self.text_color
        )
        username_value.pack(pady=5)
        
        # Password (with show/hide button)
        password_label = ctk.CTkLabel(
            content_frame, 
            text="Password:",
            font=("Segoe UI", 15, "bold"),
            text_color=self.accent_color
        )
        password_label.pack(pady=5)
        password_entry = ctk.CTkEntry(
            content_frame, 
            width=300, 
            show="*",
            font=("Segoe UI", 15),
            fg_color=self.primary_color,
            border_color=self.accent_color,
            border_width=1,
            text_color=self.text_color
        )
        password_entry.insert(0, password_record.password)
        password_entry.configure(state="readonly")  # Can't edit in view mode
        password_entry.pack(pady=5)
        
        # Show/Hide password toggle
        def toggle_password():
            if password_entry.cget("show") == "*":
                password_entry.configure(show="")
                toggle_btn.configure(text="👁 Hide")
            else:
                password_entry.configure(show="*")
                toggle_btn.configure(text="👁 Show")
        
        toggle_btn = ctk.CTkButton(
            content_frame, 
            text="👁 Show",
            font=("Segoe UI", 14, "bold"),
            fg_color=self.accent_color,
            hover_color=self.button_hover,
            border_color="#2980b9",
            border_width=1,
            command=toggle_password
        )
        toggle_btn.pack(pady=5, padx=20, fill="x")

        copy_btn = ctk.CTkButton(
            content_frame, 
            text="Copy Password",
            font=("Segoe UI", 14, "bold"),
            fg_color="#16a085",
            hover_color="#138d75",
            border_color="#117a65",
            border_width=1,
            command=lambda: self.copy_to_clipboard(password_record.password)
        )
        copy_btn.pack(pady=5, padx=20, fill="x")
        
        # URL (if exists)
        if password_record.url:
            url_label = ctk.CTkLabel(
                content_frame, 
                text="URL:",
                font=("Segoe UI", 15, "bold"),
                text_color=self.accent_color
            )
            url_label.pack(pady=5)
            url_value = ctk.CTkLabel(
                content_frame, 
                text=password_record.url,
                font=("Segoe UI", 15),
                text_color=self.text_color
            )
            url_value.pack(pady=5)
        
        # Notes (if exists)
        if password_record.notes:
            notes_label = ctk.CTkLabel(
                content_frame, 
                text="Notes:",
                font=("Segoe UI", 15, "bold"),
                text_color=self.accent_color
            )
            notes_label.pack(pady=5)
            notes_value = ctk.CTkLabel(
                content_frame, 
                text=password_record.notes, 
                wraplength=350,
                font=("Segoe UI", 15),
                text_color=self.text_color
            )
            notes_value.pack(pady=5)
        
        # Close button outside content frame (always visible)
        close_btn = ctk.CTkButton(
            view_window, 
            text="Close",
            font=("Segoe UI", 15, "bold"),
            fg_color=self.primary_color,
            hover_color=self.secondary_color,
            border_color=self.accent_color,
            border_width=1,
            command=view_window.destroy
        )
        close_btn.pack(pady=10)
        
        # Auto-size window to fit content
        view_window.update_idletasks()
        width = view_window.winfo_reqwidth()
        height = view_window.winfo_reqheight()
        view_window.geometry(f"{width}x{height}")

    def copy_to_clipboard(self, text: str) -> None:
        pyperclip.copy(text)
        self.show_success("Password copied to clipboard!")

    def show_password_generator(self, password_entry=None) -> None:
        """Show password generator popup with options."""
        from password_utils import generate_password, check_password_strength
        
        # Create generator window
        gen_window = ctk.CTkToplevel(self)
        gen_window.title("Password Generator")
        gen_window.configure(fg_color=self.bg_color)
        gen_window.transient(self)
        gen_window.grab_set()
        gen_window.protocol("WM_DELETE_WINDOW", gen_window.destroy)
        gen_window.focus_set()
        
        # Create frame for content (no scrolling needed - will auto-size)
        content_frame = ctk.CTkFrame(gen_window, fg_color=self.secondary_color, corner_radius=8)
        content_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Length selection
        length_frame = ctk.CTkFrame(content_frame, fg_color=self.secondary_color)
        length_frame.pack(pady=10, padx=20, fill="x")
        
        ctk.CTkLabel(
            length_frame, 
            text="Password Length:", 
            font=("Segoe UI", 17, "bold"),
            text_color=self.accent_color
        ).pack(pady=5)
        
        length_var = ctk.IntVar(value=16)
        length_slider = ctk.CTkSlider(
            length_frame,
            from_=8,
            to=64,
            number_of_steps=56,
            variable=length_var,
            fg_color=self.primary_color,
            progress_color=self.accent_color,
            button_color=self.accent_color
        )
        length_slider.pack(pady=5, padx=20, fill="x")
        
        length_label = ctk.CTkLabel(
            length_frame, 
            text="16",
            font=("Segoe UI", 15),
            text_color=self.text_color
        )
        length_label.pack(pady=5)
        
        def update_length_label(value):
            length_label.configure(text=str(int(value)))
        
        length_slider.configure(command=update_length_label)
        
        # Character type options
        options_frame = ctk.CTkFrame(content_frame, fg_color=self.secondary_color)
        options_frame.pack(pady=10, padx=20, fill="x")
        
        ctk.CTkLabel(
            options_frame, 
            text="Character Types:", 
            font=("Segoe UI", 17, "bold"),
            text_color=self.accent_color
        ).pack(pady=5)
        
        lowercase_var = ctk.BooleanVar(value=True)
        uppercase_var = ctk.BooleanVar(value=True)
        digits_var = ctk.BooleanVar(value=True)
        punctuation_var = ctk.BooleanVar(value=True)
        
        lowercase_cb = ctk.CTkCheckBox(
            options_frame, 
            text="Lowercase (a-z)", 
            variable=lowercase_var,
            font=("Segoe UI", 15),
            text_color=self.text_color,
            checkbox_width=20,
            checkbox_height=20
        )
        lowercase_cb.pack(pady=5, anchor="w", padx=20)
        
        uppercase_cb = ctk.CTkCheckBox(
            options_frame, 
            text="Uppercase (A-Z)", 
            variable=uppercase_var,
            font=("Segoe UI", 15),
            text_color=self.text_color,
            checkbox_width=20,
            checkbox_height=20
        )
        uppercase_cb.pack(pady=5, anchor="w", padx=20)
        
        digits_cb = ctk.CTkCheckBox(
            options_frame, 
            text="Digits (0-9)", 
            variable=digits_var,
            font=("Segoe UI", 15),
            text_color=self.text_color,
            checkbox_width=20,
            checkbox_height=20
        )
        digits_cb.pack(pady=5, anchor="w", padx=20)
        
        punctuation_cb = ctk.CTkCheckBox(
            options_frame, 
            text="Special Characters (!@#...)", 
            variable=punctuation_var,
            font=("Segoe UI", 15),
            text_color=self.text_color,
            checkbox_width=20,
            checkbox_height=20
        )
        punctuation_cb.pack(pady=5, anchor="w", padx=20)
        
        # Generated password display (initially hidden)
        password_frame = ctk.CTkFrame(content_frame, fg_color=self.secondary_color)
        password_frame.pack(pady=10, padx=20, fill="x")
        
        generated_password_var = ctk.StringVar()
        password_display = ctk.CTkEntry(
            password_frame,
            textvariable=generated_password_var,
            width=350,
            show="*",
            state="readonly",
            font=("Segoe UI", 15),
            fg_color=self.primary_color,
            border_color=self.accent_color,
            border_width=1,
            text_color=self.text_color
        )
        password_display.pack(pady=5, padx=20)
        
        show_password_var = ctk.BooleanVar(value=False)
        
        def toggle_show_password():
            if show_password_var.get():
                password_display.configure(show="")
                show_btn.configure(text="●●● Hide Password")
            else:
                password_display.configure(show="*")
                show_btn.configure(text="👁 Show Password")
        
        show_btn = ctk.CTkButton(
            password_frame,
            text="👁 Show Password",
            font=("Segoe UI", 14, "bold"),
            fg_color=self.accent_color,
            hover_color=self.button_hover,
            border_color="#2980b9",
            border_width=1,
            command=lambda: [show_password_var.set(not show_password_var.get()), toggle_show_password()]
        )
        show_btn.pack(pady=5, padx=20, fill="x")
        
        # Strength indicator
        strength_label = ctk.CTkLabel(
            password_frame, 
            text="", 
            font=("Segoe UI", 15),
            text_color="#f39c12"
        )
        strength_label.pack(pady=5)
        
        # Buttons frame - stack vertically to show full text
        button_frame = ctk.CTkFrame(content_frame, fg_color=self.secondary_color)
        button_frame.pack(pady=10, padx=20, fill="x")
        
        def generate_new_password():
            choices = []
            if lowercase_var.get():
                choices.append("1")
            if uppercase_var.get():
                choices.append("2")
            if digits_var.get():
                choices.append("3")
            if punctuation_var.get():
                choices.append("4")
            
            if not choices:
                self.show_error("Please select at least one character type!")
                return
            
            length = length_var.get()
            new_pass = generate_password(length, *choices)
            generated_password_var.set(new_pass)
            password_display.configure(state="normal")
            password_display.delete(0, "end")
            password_display.insert(0, new_pass)
            password_display.configure(state="readonly")
            
            # Check strength
            strength_result = check_password_strength(new_pass)
            strength_text = f"Strength: {strength_result['strength']} (Score: {strength_result['score']}/6)"
            strength_label.configure(text=strength_text)
            
            # Reset show/hide
            show_password_var.set(False)
            password_display.configure(show="*")
            show_btn.configure(text="👁 Show Password")
        
        generate_btn = ctk.CTkButton(
            button_frame,
            text="Generate Password",
            font=("Segoe UI", 14, "bold"),
            fg_color=self.accent_color,
            hover_color=self.button_hover,
            border_color="#2980b9",
            border_width=1,
            command=generate_new_password
        )
        generate_btn.pack(pady=5, padx=10, fill="x")
        
        def copy_generated():
            password = generated_password_var.get()
            if password:
                self.copy_to_clipboard(password)
            else:
                self.show_error("No password generated yet!")
        
        copy_btn = ctk.CTkButton(
            button_frame,
            text="Copy Password",
            font=("Segoe UI", 14, "bold"),
            fg_color="#16a085",
            hover_color="#138d75",
            border_color="#117a65",
            border_width=1,
            command=copy_generated
        )
        copy_btn.pack(pady=5, padx=10, fill="x")
        
        def use_password():
            password = generated_password_var.get()
            if password and password_entry:
                password_entry.delete(0, "end")
                password_entry.insert(0, password)
                gen_window.destroy()
            elif password:
                self.show_error("No password field to fill!")
            else:
                self.show_error("No password generated yet!")
        
        use_btn = ctk.CTkButton(
            button_frame,
            text="Use This Password",
            font=("Segoe UI", 14, "bold"),
            fg_color=self.success_color,
            hover_color="#21904d",
            border_color="#1e6e42",
            border_width=1,
            command=use_password
        )
        use_btn.pack(pady=5, padx=10, fill="x")
        
        # Close button outside content frame (always visible)
        close_btn = ctk.CTkButton(
            gen_window,
            text="Close",
            font=("Segoe UI", 15, "bold"),
            fg_color=self.primary_color,
            hover_color=self.secondary_color,
            border_color=self.accent_color,
            border_width=1,
            command=gen_window.destroy
        )
        close_btn.pack(pady=10)
        
        # Auto-size window to fit content
        gen_window.update_idletasks()
        width = gen_window.winfo_reqwidth()
        height = gen_window.winfo_reqheight()
        gen_window.geometry(f"{width}x{height}")

    def delete_password(self, password_record) -> None:
        """Delete a password record with confirmation dialog."""
        def confirm_delete():
            try:
                self.password_manager.delete_password(password_record.id)
                self.show_success(f"'{password_record.title}' deleted successfully!")
                self.load_passwords()  # Refresh the list
            except Exception as e:
                self.show_error(f"Error deleting password: {e}")
        
        # Create confirmation dialog
        confirm_dialog = CTkMessagebox(
            title="Confirm Delete",
            message=f"Are you sure you want to delete '{password_record.title}'?",
            icon="warning",
            option_1="Cancel",
            option_2="Delete"
        )
        
        # Wait for user response and handle it
        if confirm_dialog.get() == "Delete":
            confirm_delete()

    def edit_password(self, password_record) -> None:
        # Create edit window
        edit_window = ctk.CTkToplevel(self)
        edit_window.title(f"Edit: {password_record.title}")
        edit_window.configure(fg_color=self.bg_color)
        edit_window.transient(self)
        edit_window.grab_set()
        edit_window.protocol("WM_DELETE_WINDOW", edit_window.destroy)
        edit_window.focus_set()
        
        # Create frame for content (no scrolling needed - will auto-size)
        content_frame = ctk.CTkFrame(edit_window, fg_color=self.secondary_color, corner_radius=8)
        content_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Title
        ctk.CTkLabel(
            content_frame, 
            text="Title:",
            font=("Segoe UI", 15, "bold"),
            text_color=self.accent_color
        ).pack(pady=5)
        title_entry = ctk.CTkEntry(
            content_frame, 
            width=300,
            font=("Segoe UI", 15),
            fg_color=self.primary_color,
            border_color=self.accent_color,
            border_width=1,
            text_color=self.text_color
        )
        title_entry.insert(0, password_record.title)
        title_entry.pack(pady=5)
        
        # Username
        ctk.CTkLabel(
            content_frame, 
            text="Username:",
            font=("Segoe UI", 15, "bold"),
            text_color=self.accent_color
        ).pack(pady=5)
        username_entry = ctk.CTkEntry(
            content_frame, 
            width=300,
            font=("Segoe UI", 15),
            fg_color=self.primary_color,
            border_color=self.accent_color,
            border_width=1,
            text_color=self.text_color
        )
        username_entry.insert(0, password_record.username)
        username_entry.pack(pady=5)
        
        # Password
        ctk.CTkLabel(
            content_frame, 
            text="Password:",
            font=("Segoe UI", 15, "bold"),
            text_color=self.accent_color
        ).pack(pady=5)
        password_entry = ctk.CTkEntry(
            content_frame, 
            width=300, 
            show="*",
            font=("Segoe UI", 15),
            fg_color=self.primary_color,
            border_color=self.accent_color,
            border_width=1,
            text_color=self.text_color
        )
        password_entry.insert(0, password_record.password)
        password_entry.pack(pady=5)
        
        # Generate password button - opens popup
        def open_generator_edit():
            self.show_password_generator(password_entry)
        
        generate_btn = ctk.CTkButton(
            content_frame, 
            text="Generate Strong Password",
            font=("Segoe UI", 14, "bold"),
            fg_color=self.accent_color,
            hover_color=self.button_hover,
            border_color="#2980b9",
            border_width=1,
            command=open_generator_edit
        )
        generate_btn.pack(pady=5, padx=20, fill="x")
        
        # URL
        ctk.CTkLabel(
            content_frame, 
            text="URL (optional):",
            font=("Segoe UI", 15, "bold"),
            text_color=self.accent_color
        ).pack(pady=5)
        url_entry = ctk.CTkEntry(
            content_frame, 
            width=300,
            font=("Segoe UI", 15),
            fg_color=self.primary_color,
            border_color=self.accent_color,
            border_width=1,
            text_color=self.text_color
        )
        url_entry.insert(0, password_record.url or "")
        url_entry.pack(pady=5)
        
        # Notes
        ctk.CTkLabel(
            content_frame, 
            text="Notes (optional):",
            font=("Segoe UI", 15, "bold"),
            text_color=self.accent_color
        ).pack(pady=5)
        notes_entry = ctk.CTkTextbox(
            content_frame, 
            width=300, 
            height=100,
            font=("Segoe UI", 15),
            fg_color=self.primary_color,
            border_color=self.accent_color,
            border_width=1,
            text_color=self.text_color
        )
        notes_entry.insert("1.0", password_record.notes or "")
        notes_entry.pack(pady=5)
        
        # Save button
        def save_changes():
            updated_record = PasswordRecord(
                title=title_entry.get(),
                username=username_entry.get(),
                password=password_entry.get(),
                url=url_entry.get() or None,
                notes=notes_entry.get("1.0", "end-1c") or None
            )
            
            try:
                self.password_manager.update_password(password_record.id, updated_record)
                edit_window.destroy()
                self.load_passwords()
                # Show success after window is destroyed to avoid focus issues
                self.after(100, lambda: self.show_success("Password updated successfully!"))
            except Exception as e:
                self.show_error(f"Error updating password: {e}")
        
        save_btn = ctk.CTkButton(
            content_frame, 
            text="Save Changes",
            font=("Segoe UI", 15, "bold"),
            fg_color=self.success_color,
            hover_color="#21904d",
            border_color="#1e6e42",
            border_width=1,
            command=save_changes
        )
        save_btn.pack(pady=10, padx=20, fill="x")
        
        cancel_btn = ctk.CTkButton(
            content_frame, 
            text="Cancel",
            font=("Segoe UI", 15, "bold"),
            fg_color=self.primary_color,
            hover_color=self.secondary_color,
            border_color=self.accent_color,
            border_width=1,
            command=edit_window.destroy
        )
        cancel_btn.pack(pady=5, padx=20, fill="x")
        
        # Auto-size window to fit content
        edit_window.update_idletasks()
        width = edit_window.winfo_reqwidth()
        height = edit_window.winfo_reqheight()
        edit_window.geometry(f"{width}x{height}")

    def add_password_dialog(self) -> None:
        # Create add window as modal so it stays open
        add_window = ctk.CTkToplevel(self)
        add_window.title("Add New Password")
        add_window.configure(fg_color=self.bg_color)
        add_window.transient(self)
        add_window.grab_set()
        add_window.protocol("WM_DELETE_WINDOW", add_window.destroy)
        def safe_focus():
            if add_window.winfo_exists():
                add_window.focus_set()
        add_window.after(100, safe_focus)
        
        # Create frame for content (no scrolling needed - will auto-size)
        content_frame = ctk.CTkFrame(add_window, fg_color=self.secondary_color, corner_radius=8)
        content_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Title
        ctk.CTkLabel(
            content_frame, 
            text="Title:",
            font=("Segoe UI", 15, "bold"),
            text_color=self.accent_color
        ).pack(pady=5)
        title_entry = ctk.CTkEntry(
            content_frame, 
            width=300,
            font=("Segoe UI", 15),
            fg_color=self.primary_color,
            border_color=self.accent_color,
            border_width=1,
            text_color=self.text_color
        )
        title_entry.pack(pady=5)
        
        # Username
        ctk.CTkLabel(
            content_frame, 
            text="Username:",
            font=("Segoe UI", 15, "bold"),
            text_color=self.accent_color
        ).pack(pady=5)
        username_entry = ctk.CTkEntry(
            content_frame, 
            width=300,
            font=("Segoe UI", 15),
            fg_color=self.primary_color,
            border_color=self.accent_color,
            border_width=1,
            text_color=self.text_color
        )
        username_entry.pack(pady=5)
        
        # Password
        ctk.CTkLabel(
            content_frame, 
            text="Password:",
            font=("Segoe UI", 15, "bold"),
            text_color=self.accent_color
        ).pack(pady=5)
        password_entry = ctk.CTkEntry(
            content_frame, 
            width=300, 
            show="*",
            font=("Segoe UI", 15),
            fg_color=self.primary_color,
            border_color=self.accent_color,
            border_width=1,
            text_color=self.text_color
        )
        password_entry.pack(pady=5)
        
        # Generate password button - opens popup
        def open_generator():
            self.show_password_generator(password_entry)
        
        generate_btn = ctk.CTkButton(
            content_frame, 
            text="Generate Strong Password",
            font=("Segoe UI", 14, "bold"),
            fg_color=self.accent_color,
            hover_color=self.button_hover,
            border_color="#2980b9",
            border_width=1,
            command=open_generator
        )
        generate_btn.pack(pady=5, padx=20, fill="x")
        
        # URL
        ctk.CTkLabel(
            content_frame, 
            text="URL (optional):",
            font=("Segoe UI", 15, "bold"),
            text_color=self.accent_color
        ).pack(pady=5)
        url_entry = ctk.CTkEntry(
            content_frame, 
            width=300,
            font=("Segoe UI", 15),
            fg_color=self.primary_color,
            border_color=self.accent_color,
            border_width=1,
            text_color=self.text_color
        )
        url_entry.pack(pady=5)
        
        # Notes
        ctk.CTkLabel(
            content_frame, 
            text="Notes (optional):",
            font=("Segoe UI", 15, "bold"),
            text_color=self.accent_color
        ).pack(pady=5)
        notes_entry = ctk.CTkTextbox(
            content_frame, 
            width=300, 
            height=100,
            font=("Segoe UI", 15),
            fg_color=self.primary_color,
            border_color=self.accent_color,
            border_width=1,
            text_color=self.text_color
        )
        notes_entry.pack(pady=5)
        
        # Save button
        def save_password():
            new_record = PasswordRecord(
                title=title_entry.get(),
                username=username_entry.get(),
                password=password_entry.get(),
                url=url_entry.get() or None,
                notes=notes_entry.get("1.0", "end-1c") or None
            )
            
            try:
                self.password_manager.add_password(new_record)
                add_window.destroy()
                self.load_passwords()
                # Show success after window is destroyed to avoid focus issues
                self.after(100, lambda: self.show_success("Password added successfully!"))
            except Exception as e:
                self.show_error(f"Error adding password: {e}")
        
        save_btn = ctk.CTkButton(
            content_frame, 
            text="Save",
            font=("Segoe UI", 15, "bold"),
            fg_color=self.success_color,
            hover_color="#21904d",
            border_color="#1e6e42",
            border_width=1,
            command=save_password
        )
        save_btn.pack(pady=10, padx=20, fill="x")
        
        cancel_btn = ctk.CTkButton(
            content_frame, 
            text="Cancel",
            font=("Segoe UI", 15, "bold"),
            fg_color=self.primary_color,
            hover_color=self.secondary_color,
            border_color=self.accent_color,
            border_width=1,
            command=add_window.destroy
        )
        cancel_btn.pack(pady=5, padx=20, fill="x")
        
        # Auto-size window to fit content
        add_window.update_idletasks()
        width = add_window.winfo_reqwidth()
        height = add_window.winfo_reqheight()
        add_window.geometry(f"{width}x{height}")

    def search_passwords(self) -> None:
        search_term = self.search_entry.get()
        
        # Clear existing
        for widget in self.password_list_frame.winfo_children():
            widget.destroy()
        
        # Get matching passwords
        if search_term:
            passwords = self.password_manager.get_password(search_term)
        else:
            passwords = self.password_manager.get_all_passwords()
        
        # Display results
        if not passwords:
            no_results = ctk.CTkLabel(
                self.password_list_frame, 
                text="No passwords found",
                font=("Segoe UI", 17),
                text_color=self.accent_color
            )
            no_results.pack(pady=20)
            return
        
        for password in passwords:
            self._create_password_row(password)

    def lock_vault(self) -> None:
        if self.vault:
            self.vault.lock()
            self.vault = None
            self.password_manager = None
        
        self.show_login_screen()


if __name__ == "__main__":
    app = PasswordManagerApp()
    app.mainloop()