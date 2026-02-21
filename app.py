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
        
        self.vault: Optional[Vault] = None
        self.password_manager: Optional[PasswordManager] = None
        
        # Show login screen first
        self.show_login_screen()
    
    def show_login_screen(self) -> None:
        # Clear existing widgets
        for widget in self.winfo_children():
            widget.destroy()
        
        # Create frame for login
        login_frame = ctk.CTkFrame(self)
        login_frame.pack(pady=50, padx=50, fill="both", expand=True)
        
        # Title
        title = ctk.CTkLabel(
            login_frame, 
            text="Password Manager", 
            font=("Arial", 24, "bold")
        )
        title.pack(pady=20)
        
        # Vault name input
        vault_label = ctk.CTkLabel(login_frame, text="Vault Name:")
        vault_label.pack(pady=5)
        
        self.vault_name_entry = ctk.CTkEntry(login_frame, width=300)
        self.vault_name_entry.pack(pady=5)
        
        # Master password input
        password_label = ctk.CTkLabel(login_frame, text="Master Password:")
        password_label.pack(pady=5)
        
        self.master_password_entry = ctk.CTkEntry(login_frame, width=300, show="*")
        self.master_password_entry.pack(pady=5)
        
        # Buttons
        button_frame = ctk.CTkFrame(login_frame)
        button_frame.pack(pady=20)
        
        create_btn = ctk.CTkButton(
            button_frame, 
            text="Create Vault", 
            command=self.create_vault
        )
        create_btn.pack(side="left", padx=10)
        
        unlock_btn = ctk.CTkButton(
            button_frame, 
            text="Unlock Vault",
            command=self.unlock_vault
        )
        unlock_btn.pack(side="left", padx=10)

    def create_vault(self) -> None:
        vault_name = self.vault_name_entry.get()
        password = self.master_password_entry.get()
        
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
        top_frame = ctk.CTkFrame(self)
        top_frame.pack(fill="x", padx=10, pady=10)
        
        title = ctk.CTkLabel(
            top_frame, 
            text=f"Vault: {self.vault.name}",
            font=("Arial", 20, "bold")
        )
        title.pack(side="left", padx=10)
        
        lock_btn = ctk.CTkButton(
            top_frame, 
            text="Lock", 
            command=self.lock_vault
        )
        lock_btn.pack(side="right", padx=10)
        
        # Search bar
        search_frame = ctk.CTkFrame(self)
        search_frame.pack(fill="x", padx=10, pady=5)
        
        self.search_entry = ctk.CTkEntry(
            search_frame, 
            placeholder_text="Search passwords..."
        )
        self.search_entry.pack(side="left", fill="x", expand=True, padx=5)
        
        search_btn = ctk.CTkButton(
            search_frame, 
            text="Search", 
            command=self.search_passwords
        )
        search_btn.pack(side="left", padx=5)
        
        # Password list (scrollable)
        self.password_list_frame = ctk.CTkScrollableFrame(self)
        self.password_list_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Action buttons
        button_frame = ctk.CTkFrame(self)
        button_frame.pack(fill="x", padx=10, pady=10)
        
        add_btn = ctk.CTkButton(
            button_frame, 
            text="Add Password",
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
        pass_frame = ctk.CTkFrame(self.password_list_frame)
        pass_frame.pack(fill="x", padx=5, pady=5)
        
        # Show title and username
        title_label = ctk.CTkLabel(
            pass_frame, 
            text=password.title, 
            font=("Arial", 14, "bold")
        )
        title_label.pack(side="left", padx=10)
        
        username_label = ctk.CTkLabel(pass_frame, text=password.username)
        username_label.pack(side="left", padx=10)
        
        # Action buttons
        view_btn = ctk.CTkButton(
            pass_frame, 
            text="View", 
            width=60,
            command=lambda p=password: self.view_password(p)
        )
        view_btn.pack(side="right", padx=5)
        
        edit_btn = ctk.CTkButton(
            pass_frame, 
            text="Edit", 
            width=60,
            command=lambda p=password: self.edit_password(p)
        )
        edit_btn.pack(side="right", padx=5)
        
        delete_btn = ctk.CTkButton(
            pass_frame, 
            text="Delete", 
            width=60,
            command=lambda p=password: self.delete_password(p)
        )
        delete_btn.pack(side="right", padx=5)

    def view_password(self, password_record) -> None:
        # Create popup window
        view_window = ctk.CTkToplevel(self)
        view_window.title(f"View: {password_record.title}")
        view_window.geometry("400x300")
        
        # Title
        title_label = ctk.CTkLabel(view_window, text="Title:")
        title_label.pack(pady=5)
        title_value = ctk.CTkLabel(
            view_window, 
            text=password_record.title,
            font=("Arial", 12, "bold")
        )
        title_value.pack(pady=5)
        
        # Username
        username_label = ctk.CTkLabel(view_window, text="Username:")
        username_label.pack(pady=5)
        username_value = ctk.CTkLabel(view_window, text=password_record.username)
        username_value.pack(pady=5)
        
        # Password (with show/hide button)
        password_label = ctk.CTkLabel(view_window, text="Password:")
        password_label.pack(pady=5)
        password_entry = ctk.CTkEntry(view_window, width=300, show="*")
        password_entry.insert(0, password_record.password)
        password_entry.configure(state="readonly")  # Can't edit in view mode
        password_entry.pack(pady=5)
        
        # Show/Hide password toggle
        def toggle_password():
            if password_entry.cget("show") == "*":
                password_entry.configure(show="")
                toggle_btn.configure(text="Hide")
            else:
                password_entry.configure(show="*")
                toggle_btn.configure(text="Show")
        
        toggle_btn = ctk.CTkButton(
            view_window, 
            text="Show", 
            command=toggle_password
        )
        toggle_btn.pack(pady=5)

        copy_btn = ctk.CTkButton(
            view_window, 
            text="Copy Password",
            command=lambda: self.copy_to_clipboard(password_record.password)
        )
        copy_btn.pack(pady=5)
        
        # URL (if exists)
        if password_record.url:
            url_label = ctk.CTkLabel(view_window, text="URL:")
            url_label.pack(pady=5)
            url_value = ctk.CTkLabel(view_window, text=password_record.url)
            url_value.pack(pady=5)
        
        # Close button
        close_btn = ctk.CTkButton(
            view_window, 
            text="Close",
            command=view_window.destroy
        )
        close_btn.pack(pady=10)

    def copy_to_clipboard(self, text: str) -> None:
        pyperclip.copy(text)
        self.show_success("Password copied to clipboard!")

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
        edit_window.geometry("400x500")
        
        # Title
        ctk.CTkLabel(edit_window, text="Title:").pack(pady=5)
        title_entry = ctk.CTkEntry(edit_window, width=300)
        title_entry.insert(0, password_record.title)
        title_entry.pack(pady=5)
        
        # Username
        ctk.CTkLabel(edit_window, text="Username:").pack(pady=5)
        username_entry = ctk.CTkEntry(edit_window, width=300)
        username_entry.insert(0, password_record.username)
        username_entry.pack(pady=5)
        
        # Password
        ctk.CTkLabel(edit_window, text="Password:").pack(pady=5)
        password_entry = ctk.CTkEntry(edit_window, width=300, show="*")
        password_entry.insert(0, password_record.password)
        password_entry.pack(pady=5)
        
        # URL
        ctk.CTkLabel(edit_window, text="URL (optional):").pack(pady=5)
        url_entry = ctk.CTkEntry(edit_window, width=300)
        url_entry.insert(0, password_record.url or "")
        url_entry.pack(pady=5)
        
        # Notes
        ctk.CTkLabel(edit_window, text="Notes (optional):").pack(pady=5)
        notes_entry = ctk.CTkTextbox(edit_window, width=300, height=100)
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
                self.show_success("Password updated successfully!")
                edit_window.destroy()
                self.load_passwords()
            except Exception as e:
                self.show_error(f"Error updating password: {e}")
        
        save_btn = ctk.CTkButton(
            edit_window, 
            text="Save Changes", 
            command=save_changes
        )
        save_btn.pack(pady=10)
        
        cancel_btn = ctk.CTkButton(
            edit_window, 
            text="Cancel",
            command=edit_window.destroy
        )
        cancel_btn.pack(pady=5)

    def add_password_dialog(self) -> None:
        # Create add window as modal so it stays open
        add_window = ctk.CTkToplevel(self)
        add_window.title("Add New Password")
        add_window.geometry("400x500")
        add_window.transient(self)
        add_window.grab_set()
        add_window.protocol("WM_DELETE_WINDOW", add_window.destroy)
        add_window.after(100, add_window.focus_set)
        
        # Title
        ctk.CTkLabel(add_window, text="Title:").pack(pady=5)
        title_entry = ctk.CTkEntry(add_window, width=300)
        title_entry.pack(pady=5)
        
        # Username
        ctk.CTkLabel(add_window, text="Username:").pack(pady=5)
        username_entry = ctk.CTkEntry(add_window, width=300)
        username_entry.pack(pady=5)
        
        # Password
        ctk.CTkLabel(add_window, text="Password:").pack(pady=5)
        password_entry = ctk.CTkEntry(add_window, width=300, show="*")
        password_entry.pack(pady=5)
        
        # Generate password button
        def generate_pass():
            from password_utils import generate_password
            new_pass = generate_password(16, "1", "2", "3", "4")
            password_entry.delete(0, "end")
            password_entry.insert(0, new_pass)
        
        generate_btn = ctk.CTkButton(
            add_window, 
            text="Generate Strong Password",
            command=generate_pass
        )
        generate_btn.pack(pady=5)
        
        # URL
        ctk.CTkLabel(add_window, text="URL (optional):").pack(pady=5)
        url_entry = ctk.CTkEntry(add_window, width=300)
        url_entry.pack(pady=5)
        
        # Notes
        ctk.CTkLabel(add_window, text="Notes (optional):").pack(pady=5)
        notes_entry = ctk.CTkTextbox(add_window, width=300, height=100)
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
                self.show_success("Password added successfully!")
                add_window.destroy()
                self.load_passwords()
            except Exception as e:
                self.show_error(f"Error adding password: {e}")
        
        save_btn = ctk.CTkButton(
            add_window, 
            text="Save", 
            command=save_password
        )
        save_btn.pack(pady=10)
        
        cancel_btn = ctk.CTkButton(
            add_window, 
            text="Cancel",
            command=add_window.destroy
        )
        cancel_btn.pack(pady=5)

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
                font=("Arial", 14)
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