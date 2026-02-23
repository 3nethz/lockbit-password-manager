import tkinter as tk
from datetime import datetime
from tkinter import filedialog
from typing import Optional

import customtkinter as ctk
from CTkMessagebox import CTkMessagebox
import pyperclip

from password_manager import PasswordManager
from password_record import PasswordRecord
from password_utils import check_password_strength, generate_password
from vault import Vault, VaultError, get_metadata_path
class ToolTip:
    """A clean, modern tooltip for CustomTkinter widgets."""
    def __init__(self, widget, text, delay=500):
        self.widget = widget
        self.text = text
        self.delay = delay  # Milliseconds to wait before showing
        self.tooltip_window = None
        self.id = None
        
        # Bind mouse events
        self.widget.bind("<Enter>", self.schedule, add="+")
        self.widget.bind("<Leave>", self.hide, add="+")
        self.widget.bind("<ButtonPress>", self.hide, add="+") # Hide when clicked

    def schedule(self, event=None):
        self.unschedule()
        self.id = self.widget.after(self.delay, self.show)

    def unschedule(self):
        id_ = self.id
        self.id = None
        if id_:
            self.widget.after_cancel(id_)

    def hide(self, event=None):
        self.unschedule()
        if self.tooltip_window:
            self.tooltip_window.destroy()
            self.tooltip_window = None

    def show(self, event=None):
        # Calculate tooltip position slightly below and to the right of the cursor
        x = self.widget.winfo_rootx() + 25
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 5
        
        self.tooltip_window = ctk.CTkToplevel(self.widget)
        # Remove standard window borders and title bar
        self.tooltip_window.wm_overrideredirect(True)
        self.tooltip_window.wm_geometry(f"+{x}+{y}")
        
        # Style the tooltip to match our new CustomTkinter theme
        label = ctk.CTkLabel(
            self.tooltip_window, 
            text=self.text, 
            fg_color="#343638",    # Matches our input_bg color
            text_color="#DCE4EE",  # Matches our text_primary
            corner_radius=6,
            font=("Segoe UI", 12),
            padx=10, 
            pady=5
        )
        label.pack()

class PasswordManagerApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Password Manager")
        self.geometry("850x650")
        
        # --- Modern Professional Color Scheme ---
        self.bg_color = "#242424"           # Standard CTk app background
        self.surface_color = "#2B2B2B"      # Standard CTk frame color
        self.input_bg = "#343638"           # Standard CTk entry background
        
        # Single Uniform Button Color (CTk Default Blue)
        self.button_color = "#1F6AA5"       
        self.button_hover = "#144870"       
        
        # Typography & Borders
        self.text_primary = "#DCE4EE"       # CTk standard text color
        self.text_secondary = "#A6A8AB"     # CTk muted text
        self.border_color = "#565B5E"       # CTk standard border color

        # Configure app appearance
        ctk.set_appearance_mode("dark")
        self.configure(fg_color=self.bg_color)
        
        self.vault = None
        self.password_manager = None
        
        # Show login screen first
        self.show_login_screen()

    def _create_form_field(
        self,
        parent: ctk.CTkFrame,
        label: str,
        value: str = "",
        show: str = "",
        height: int = None
    ):
        """Create a standardized form field with modern muted labels."""
        ctk.CTkLabel(
            parent,
            text=label,
            font=("Segoe UI", 13, "bold"),
            text_color=self.text_secondary
        ).pack(pady=(10, 2), anchor="w", padx=20)  # Left-aligned with padding
        
        if height:
            widget = ctk.CTkTextbox(
                parent,
                width=350,
                height=height,
                font=("Segoe UI", 14),
                fg_color=self.input_bg,
                border_color=self.border_color,
                border_width=1,
                corner_radius=6,
                text_color=self.text_primary
            )
            if value:
                widget.insert("1.0", value)
        else:
            widget = ctk.CTkEntry(
                parent,
                width=350,
                height=38,
                show=show,
                font=("Segoe UI", 14),
                fg_color=self.input_bg,
                border_color=self.border_color,
                border_width=1,
                corner_radius=6,
                text_color=self.text_primary
            )
            if value:
                widget.insert(0, value)
        widget.pack(pady=(0, 10), padx=20)
        return widget

    def _create_modal_window(self, title: str) -> ctk.CTkToplevel:
        """Create a standardized modal window."""
        window = ctk.CTkToplevel(self)
        window.title(title)
        window.configure(fg_color=self.bg_color)
        window.transient(self)
        window.grab_set()
        window.protocol("WM_DELETE_WINDOW", window.destroy)
        window.focus_set()
        return window

    def _create_content_frame(self, parent: ctk.CTkToplevel) -> ctk.CTkFrame:
        """Create standardized content frame."""
        frame = ctk.CTkFrame(parent, fg_color=self.surface_color, corner_radius=10)
        frame.pack(fill="both", expand=True, padx=20, pady=20)
        return frame

    def _auto_size_window(self, window: ctk.CTkToplevel) -> None:
        """Auto-size window to fit content."""
        window.update_idletasks()
        width = window.winfo_reqwidth() + 40
        height = window.winfo_reqheight() + 40
        window.geometry(f"{width}x{height}")

    # ------------------------------------------------------------------
    # Password strength helpers (DRY refactor)
    # ------------------------------------------------------------------
    def _get_strength_color(self, score: int) -> str:
        """Return hex color code based on password strength score."""
        if score < 3:
            return "#EF4444"
        if score < 5:
            return "#F59E0B"
        return "#10B981"

    def _update_strength_ui(self, bar: ctk.CTkProgressBar, label: ctk.CTkLabel, password: str) -> None:
        """Update a strength progress bar and label for the given password.

        This consolidates the previously duplicated logic used in both
        the add/edit form and the generator dialog.
        """
        if not password:
            bar.set(0)
            label.configure(text="")
            return
        
        result = check_password_strength(password)
        score = result.score
        bar.set(score / 6.0)
        bar.configure(progress_color=self._get_strength_color(score))
        label.configure(text=f"{result.strength} ({score}/6)")

    def _create_button(
        self,
        parent,
        text: str,
        command,
        **kwargs
    ) -> ctk.CTkButton:
        """Create a standardized button using the single app-wide color."""
        # Clean out any inherited kwargs related to color to enforce uniformity
        kwargs.pop('fg_color', None)
        kwargs.pop('hover_color', None)
        kwargs.pop('border_color', None)
        
        return ctk.CTkButton(
            parent,
            text=text,
            font=("Segoe UI", 14, "bold"),
            fg_color=self.button_color,
            hover_color=self.button_hover,
            text_color="#FFFFFF",
            corner_radius=6,
            height=38,
            command=command,
            **kwargs,
        )

    def _password_form_dialog(
        self,
        title: str,
        record: Optional[PasswordRecord],
        save_action,
        success_message: str,
        safe_focus: bool = False,
    ) -> None:
        window = self._create_modal_window(title)
        if safe_focus:
            def _sf():
                if window.winfo_exists():
                    window.focus_set()
            window.after(100, _sf)
            
        content_frame = self._create_content_frame(window)

        # Header Title
        ctk.CTkLabel(
            content_frame, 
            text=title,
            font=("Segoe UI", 20, "bold"),
            text_color=self.text_primary
        ).pack(pady=(10, 20))

        title_entry = self._create_form_field(content_frame, "Title", value=record.title if record else "")
        username_entry = self._create_form_field(content_frame, "Username", value=record.username if record else "")

        # Password field with inline toggle (similar to view dialog)
        pwd_container = ctk.CTkFrame(content_frame, fg_color="transparent")
        pwd_container.pack(fill="x", pady=(10, 0), padx=20)
        ctk.CTkLabel(
            pwd_container,
            text="Password",
            font=("Segoe UI", 13, "bold"),
            text_color=self.text_secondary
        ).pack(anchor="w", pady=(0, 2))

        input_group = ctk.CTkFrame(pwd_container, fg_color="transparent")
        input_group.pack(fill="x")

        password_entry = ctk.CTkEntry(
            input_group,
            width=350,
            height=38,
            show="*",
            font=("Segoe UI", 14),
            fg_color=self.input_bg,
            border_color=self.border_color,
            border_width=1,
            corner_radius=6,
            text_color=self.text_primary
        )
        if record and record.password:
            password_entry.insert(0, record.password)
        password_entry.pack(side="left", fill="x", expand=True)

        def toggle_pwd():
            current = password_entry.cget("show")
            password_entry.configure(show="" if current == "*" else "*")

        toggle_btn = ctk.CTkButton(
            input_group,
            text="👁",
            width=38,
            height=38,
            fg_color=self.input_bg,
            hover_color=self.border_color,
            text_color=self.text_secondary,
            command=toggle_pwd
        )
        toggle_btn.pack(side="right", padx=(5, 0))

        # strength indicator for manual entry (add spacing above to separate from field)
        strength_bar = ctk.CTkProgressBar(content_frame, height=6, corner_radius=3, fg_color=self.surface_color)
        strength_bar.pack(fill="x", padx=20, pady=(15, 10))
        strength_bar.set(0)
        strength_label = ctk.CTkLabel(content_frame, text="", font=("Segoe UI", 12), text_color=self.text_secondary)
        strength_label.pack()

        def _update_strength(event=None):
            # delegate to shared helper
            self._update_strength_ui(strength_bar, strength_label, password_entry.get())

        password_entry.bind("<KeyRelease>", _update_strength)

        gen_btn = self._create_button(content_frame, "Generate Strong Password", lambda: self.show_password_generator(password_entry))
        gen_btn.pack(pady=(0, 15), padx=20, fill="x")

        url_entry = self._create_form_field(content_frame, "URL (optional)", value=record.url or "" if record else "")
        notes_entry = self._create_form_field(content_frame, "Notes (optional)", value=record.notes or "" if record else "", height=80)

        def _save():
            if not title_entry.get().strip():
                self.show_error("Title cannot be empty!")
                return
            # strip whitespace out of URL input before storing
            raw_url = url_entry.get().strip()
            new_rec = PasswordRecord(
                title=title_entry.get(),
                username=username_entry.get(),
                password=password_entry.get(),
                url=raw_url or None,
                notes=notes_entry.get("1.0", "end-1c") or None,
            )
            try:
                save_action(new_rec)
                window.destroy()
                self.load_passwords()
                self.after(100, lambda: self.show_success(success_message))
            except Exception as e:
                self.show_error(f"Error saving password: {e}")

        # Action Buttons Frame
        action_frame = ctk.CTkFrame(content_frame, fg_color="transparent")
        action_frame.pack(pady=20, fill="x", padx=20)

        cancel_btn = self._create_button(action_frame, "Cancel", window.destroy)
        cancel_btn.pack(side="left", expand=True, fill="x", padx=(0, 5))

        save_btn = self._create_button(action_frame, "Save Password", _save)
        save_btn.pack(side="right", expand=True, fill="x", padx=(5, 0))

        self._auto_size_window(window)
    
    def show_login_screen(self) -> None:
        for widget in self.winfo_children():
            widget.destroy()
        
        # Center container
        login_container = ctk.CTkFrame(self, fg_color="transparent")
        login_container.place(relx=0.5, rely=0.5, anchor="center")
        
        # Set a fixed width so it doesn't stretch weirdly on large screens
        login_frame = ctk.CTkFrame(login_container, fg_color=self.surface_color, corner_radius=15, width=400)
        login_frame.pack(fill="both", expand=True, padx=20, pady=20)
        
        # --- App Icon & Typography ---
        icon_label = ctk.CTkLabel(
            login_frame, 
            text="🔐", # You can replace this with a CTkImage later!
            font=("Segoe UI", 48)
        )
        icon_label.pack(pady=(30, 5))

        title = ctk.CTkLabel(
            login_frame, 
            text="Secure Vault", 
            font=("Segoe UI", 28, "bold"),
            text_color=self.text_primary
        )
        title.pack(pady=(0, 5))
        
        subtitle = ctk.CTkLabel(
            login_frame, 
            text="Enter your credentials to continue", 
            font=("Segoe UI", 14),
            text_color=self.text_secondary
        )
        subtitle.pack(pady=(0, 25))
        
        # --- Inputs ---
        self.vault_name_entry = self._create_form_field(login_frame, "Vault Name")
        
        # Custom Master Password Field with Inline Toggle
        pwd_container = ctk.CTkFrame(login_frame, fg_color="transparent")
        pwd_container.pack(fill="x", pady=(0, 10), padx=20)
        
        ctk.CTkLabel(pwd_container, text="Master Password", font=("Segoe UI", 13, "bold"), 
                     text_color=self.text_secondary).pack(anchor="w", pady=(0, 2))
                     
        input_group = ctk.CTkFrame(pwd_container, fg_color="transparent")
        input_group.pack(fill="x")
        
        self.master_password_entry = ctk.CTkEntry(
            input_group, show="*", font=("Segoe UI", 14), height=38,
            fg_color=self.input_bg, border_color=self.border_color, corner_radius=6, text_color=self.text_primary
        )
        self.master_password_entry.pack(side="left", fill="x", expand=True, padx=(0, 5))
        
        def toggle_login_pwd():
            current_show = self.master_password_entry.cget("show")
            self.master_password_entry.configure(show="" if current_show == "*" else "*")
            
        toggle_btn = ctk.CTkButton(
            input_group, text="👁", width=38, height=38, fg_color=self.input_bg, 
            hover_color=self.border_color, text_color=self.text_secondary, command=toggle_login_pwd
        )
        toggle_btn.pack(side="right")

        # --- Button Hierarchy ---
        button_frame = ctk.CTkFrame(login_frame, fg_color="transparent")
        button_frame.pack(pady=(15, 30), padx=20, fill="x")
        
        # Primary Action (Big, bold, colored)
        unlock_btn = self._create_button(button_frame, "Unlock Vault", self.unlock_vault)
        unlock_btn.pack(fill="x", pady=(0, 10))
        
        # Secondary Action (Ghost button, blends in until hovered)
        create_btn = ctk.CTkButton(
            button_frame, text="Create New Vault", font=("Segoe UI", 14, "bold"),
            fg_color="transparent", hover_color=self.input_bg, text_color=self.text_secondary,
            command=self.create_vault, height=38
        )
        create_btn.pack(fill="x")

        # --- Focus Management ---
        self.vault_name_entry.focus()
        self.master_password_entry.bind("<Return>", lambda e: self.unlock_vault())
        self.vault_name_entry.bind("<Return>", lambda e: self.master_password_entry.focus())

    def create_vault(self) -> None:
        vault_name = self.vault_name_entry.get().strip()
        password = self.master_password_entry.get()

        if not vault_name:
            self.show_error("Vault name cannot be empty!")
            return
        if not password:
            self.show_error("Master password cannot be empty!")
            return

        try:
            self.vault = Vault(vault_name)
            self.vault.create(password)
            # vault.create should unlock internally, but ensure state
            if not self.vault.unlock(password):
                raise VaultError("Failed to unlock newly created vault!")
            self.password_manager = PasswordManager(self.vault)
            self.show_success(f"Vault '{vault_name}' created successfully!")
            self.show_main_screen()
        except Exception as e:  # ValueError, VaultError, etc.
            self.show_error(str(e))

    def unlock_vault(self) -> None:
        vault_name = self.vault_name_entry.get()
        password = self.master_password_entry.get()

        try:
            self.vault = Vault(vault_name)
            metadata_path = get_metadata_path(vault_name)
            if not metadata_path.exists():
                raise VaultError(f"Vault '{vault_name}' not found!")
            self.vault.load(metadata_path)
            if not self.vault.unlock(password):
                raise VaultError("Incorrect password!")
            self.password_manager = PasswordManager(self.vault)
            self.show_main_screen()
        except Exception as e:
            self.show_error(str(e))

    def show_error(self, message: str) -> None:
        CTkMessagebox(title="Error", message=message, icon="cancel", fade_in_duration=2)

    def show_success(self, message: str) -> None:
        CTkMessagebox(title="Success", message=message, icon="check", fade_in_duration=2)
        
    def show_main_screen(self) -> None:
        for widget in self.winfo_children():
            widget.destroy()
        
        # Header
        top_frame = ctk.CTkFrame(self, fg_color=self.surface_color, corner_radius=0, height=70)
        top_frame.pack(fill="x")
        top_frame.pack_propagate(False)
        
        title = ctk.CTkLabel(
            top_frame, 
            text=f"Vault: {self.vault.name}",
            font=("Segoe UI", 20, "bold"),
            text_color=self.text_primary
        )
        title.pack(side="left", padx=20, pady=20)
        
        lock_btn = self._create_button(top_frame, "Lock Vault", self.lock_vault, width=100)
        lock_btn.pack(side="right", padx=20, pady=15)
        
        # ADD THIS - Settings button
        settings_btn = self._create_button(top_frame, "⚙ Settings", self.show_settings, width=100)
        settings_btn.pack(side="right", padx=(0, 10), pady=15)
        
        # Toolbar (Search & Add)
        toolbar = ctk.CTkFrame(self, fg_color="transparent")
        toolbar.pack(fill="x", padx=20, pady=(20, 10))
        
        self.search_entry = ctk.CTkEntry(
            toolbar, 
            placeholder_text="Search passwords...",
            font=("Segoe UI", 14),
            height=40,
            fg_color=self.input_bg,
            border_color=self.border_color,
            border_width=1,
            corner_radius=6,
            text_color=self.text_primary
        )
        self.search_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))
        
        search_btn = self._create_button(toolbar, "Search", self.search_passwords, width=100)
        search_btn.pack(side="left", padx=(0, 10))

        # button to clear search / show all passwords (hidden until a search is active)
        self.show_all_btn = self._create_button(toolbar, "Show All", self.show_all_passwords, width=100)
        # do not pack yet; will be managed in search_passwords

        add_btn = self._create_button(toolbar, "+ Add Password", self.add_password_dialog, width=140)
        add_btn.pack(side="right")
        

        # List Container
        self.password_list_frame = ctk.CTkScrollableFrame(
            self,
            fg_color=self.bg_color,
            corner_radius=0
        )
        self.password_list_frame.pack(fill="both", expand=True, padx=15, pady=5)

        # Column headers – placed inside scrollable frame so they align with rows
        # Column headers inside the scrollable frame
        self.header_frame = ctk.CTkFrame(self.password_list_frame, fg_color=self.surface_color, corner_radius=0, height=30)
        self.header_frame.pack(fill="x", padx=5, pady=(5,0))
        self.header_frame.pack_propagate(False)

        self.header_frame.grid_columnconfigure(0, weight=3, uniform="col")
        self.header_frame.grid_columnconfigure(1, weight=5, uniform="col")
        self.header_frame.grid_columnconfigure(2, weight=0, minsize=120)

        ctk.CTkLabel(
            self.header_frame, text="Title", font=("Segoe UI", 12, "bold"), 
            text_color=self.text_secondary, anchor="w"
        ).grid(row=0, column=0, padx=(15,10), sticky="ew")

        ctk.CTkLabel(
            self.header_frame, text="Username", font=("Segoe UI", 12, "bold"), 
            text_color=self.text_secondary, anchor="w"
        ).grid(row=0, column=1, padx=5, sticky="ew")
        # actions column intentionally left blank
        
        # Footer showing overall stats (count and last updated)
        footer = ctk.CTkFrame(self, fg_color=self.surface_color, height=40)
        footer.pack(fill="x", padx=15, pady=(0,10))
        footer.pack_propagate(False)

        self.status_count_label = ctk.CTkLabel(
            footer,
            text="",
            font=("Segoe UI", 12),
            text_color=self.text_secondary,
            anchor="w"
        )
        self.status_count_label.pack(side="left", padx=(10,0))

        self.status_updated_label = ctk.CTkLabel(
            footer,
            text="",
            font=("Segoe UI", 12),
            text_color=self.text_secondary,
            anchor="e"
        )
        self.status_updated_label.pack(side="right", padx=(0,10))

        self.load_passwords()
        # search status label: shows result count & query when active
        self.search_status_label = ctk.CTkLabel(
            self,
            text="",
            font=("Segoe UI", 12),
            text_color=self.text_secondary
        )
        self.search_status_label.pack(fill="x", padx=20, pady=(0,5))

        self.bind("<Motion>", lambda e: self._reset_auto_lock_timer())
        self.bind("<KeyPress>", lambda e: self._reset_auto_lock_timer())

        # begin periodic status refresh (updates relative time every minute)
        self._start_status_timer()
        self._reset_auto_lock_timer()

    def _render_passwords(self, passwords) -> None:
        # keep latest list for refreshing status later
        self.current_passwords = passwords

        for widget in self.password_list_frame.winfo_children():
            # keep header intact
            if hasattr(self, 'header_frame') and widget is self.header_frame:
                continue
            widget.destroy()

        # Update status labels at end of method; prepare defaults now
        count_text = "0 passwords stored"
        updated_text = ""

        if not passwords:
            empty_frame = ctk.CTkFrame(self.password_list_frame, fg_color="transparent")
            empty_frame.pack(expand=True, fill="both", pady=60)
            
            icon_label = ctk.CTkLabel(empty_frame, text="📭", font=("Segoe UI", 48), text_color=self.border_color)
            icon_label.pack(pady=(0, 10))
            
            text_label = ctk.CTkLabel(empty_frame, text="It's quiet in here...", 
                                      font=("Segoe UI", 16, "bold"), text_color=self.text_secondary)
            text_label.pack()
            
            subtext_label = ctk.CTkLabel(empty_frame, text="Click '+ Add Password' to get started.", 
                                         font=("Segoe UI", 14), text_color=self.border_color)
            subtext_label.pack()
        else:
            # render each row
            for password in passwords:
                self._create_password_row(password)

            # compute summary information
            count_text = f"{len(passwords)} password{'s' if len(passwords) != 1 else ''} stored"
            updated_text = self._compute_relative_update(passwords)

        # finally update the labels if they exist
        if hasattr(self, 'status_count_label'):
            self.status_count_label.configure(text=count_text)
        if hasattr(self, 'status_updated_label'):
            self.status_updated_label.configure(text=updated_text)

    def load_passwords(self) -> None:
        passwords = self.password_manager.get_all_passwords()
        self._render_passwords(passwords)

    def _compute_relative_update(self, passwords):
        """Return a human-friendly delta string for the newest password."""
        if not passwords:
            return ""
        latest = max((p.last_modified_at or p.created_at) for p in passwords)
        delta = datetime.now() - latest
        if delta.days >= 1:
            return f"Last updated: {delta.days} day{'s' if delta.days != 1 else ''} ago"
        elif delta.seconds >= 3600:
            hours = delta.seconds // 3600
            return f"Last updated: {hours} hour{'s' if hours != 1 else ''} ago"
        elif delta.seconds >= 60:
            mins = delta.seconds // 60
            return f"Last updated: {mins} minute{'s' if mins != 1 else ''} ago"
        else:
            return "Last updated: just now"


    def _create_password_row(self, password) -> None:
            # visually delineate each row with a subtle border
            pass_frame = ctk.CTkFrame(
                self.password_list_frame,
                fg_color=self.surface_color,
                corner_radius=8,
                border_width=1,
                border_color=self.border_color,
                height=70
            )
            pass_frame.pack(fill="x", padx=5, pady=4)
            pass_frame.pack_propagate(False)

            # right-click context menu for convenience
            menu = tk.Menu(self, tearoff=0)
            menu.add_command(label="Copy password", command=lambda p=password: self.copy_to_clipboard(p.password))
            menu.add_command(label="Copy username", command=lambda p=password: self.copy_to_clipboard(p.username))
            menu.add_separator()
            menu.add_command(label="Edit", command=lambda p=password: self.edit_password(p))
            menu.add_command(label="Delete", command=lambda p=password: self.delete_password(p))

            def show_menu(event, m=menu):
                try:
                    m.tk_popup(event.x_root, event.y_root)
                finally:
                    m.grab_release()

            # bind row itself and all direct children so click area covers entire width
            pass_frame.bind("<Button-3>", show_menu)
            def bind_to_children(widget):
                for child in widget.winfo_children():
                    child.bind("<Button-3>", show_menu)
                    bind_to_children(child)
            # schedule binding after children are created (later in this method)
            attach_menu_to_frame = bind_to_children

            # --- THE GRID MAGIC ---
            # The 'uniform="col"' argument forces the columns to strictly align 
            # based on weights across all independent frames, ignoring text length.
            pass_frame.grid_columnconfigure(0, weight=3, uniform="col")  
            pass_frame.grid_columnconfigure(1, weight=5, uniform="col")  
            pass_frame.grid_columnconfigure(2, weight=0, minsize=120)  # Fixed width for the 3 buttons

            # 2. Title (Column 0)
            title_label = ctk.CTkLabel(
                pass_frame, 
                text=password.title, 
                font=("Segoe UI", 16, "bold"),
                text_color=self.text_primary,
                anchor="w"
            )
            # Add rowspan=2 so it spans perfectly beside the stacked username & date
            title_label.grid(row=0, column=0, rowspan=2, padx=(15, 10), pady=10, sticky="ew")

            # 3. Username (Column 1, Row 0)
            username_label = ctk.CTkLabel(
                pass_frame, 
                text=password.username,
                font=("Segoe UI", 14),
                text_color=self.text_secondary,
                anchor="w"
            )
            # Tweak the bottom padding so it sits closer to the date
            username_label.grid(row=0, column=1, padx=10, pady=(12, 0), sticky="ew")

            # 4. Date Info (Column 1, Row 1)
            # Ensure we have a default creation date if the object is older and missing it
            try:
                date_text = f"Created: {password.created_at.strftime('%b %d, %Y')}"
                if hasattr(password, 'last_modified_at') and password.last_modified_at and password.last_modified_at != password.created_at:
                    date_text += f"  •  Modified: {password.last_modified_at.strftime('%b %d, %Y')}"
            except AttributeError:
                date_text = "Legacy entry"

            date_label = ctk.CTkLabel(
                pass_frame,
                text=date_text,
                font=("Segoe UI", 11),
                text_color=self.border_color,
                anchor="w"
            )
            date_label.grid(row=1, column=1, padx=10, pady=(0, 12), sticky="ew")

            # 5. Action Buttons (Column 2)
            actions_frame = ctk.CTkFrame(pass_frame, fg_color="transparent")
            # Add rowspan=2 here as well to center the buttons vertically
            actions_frame.grid(row=0, column=2, rowspan=2, padx=(10, 15), pady=10, sticky="e")

            view_btn = ctk.CTkButton(
                actions_frame, text="👁", width=30, height=30,
                font=("Segoe UI", 16), fg_color="transparent", hover_color=self.input_bg, 
                text_color=self.text_secondary, command=lambda p=password: self.view_password(p)
            )
            view_btn.pack(side="left", padx=2)
            ToolTip(view_btn, "View password details")

            edit_btn = ctk.CTkButton(
                actions_frame, text="✎", width=30, height=30,
                font=("Segoe UI", 18), fg_color="transparent", hover_color=self.input_bg, 
                text_color=self.text_secondary, command=lambda p=password: self.edit_password(p)
            )
            edit_btn.pack(side="left", padx=2)
            ToolTip(edit_btn, "Edit this password")

            delete_btn = ctk.CTkButton(
                actions_frame, text="🗑", width=30, height=30,
                font=("Segoe UI", 16), fg_color="transparent", hover_color="#4A1C1C", 
                text_color="#EF4444", command=lambda p=password: self.delete_password(p)
            )
            delete_btn.pack(side="left", padx=2)
            ToolTip(delete_btn, "Delete this password")
            
            # ensure context menu works when right-clicking any sub-widget
            attach_menu_to_frame(pass_frame)

    def view_password(self, password_record) -> None:
        view_window = self._create_modal_window(f"View: {password_record.title}")
        content_frame = self._create_content_frame(view_window)
        
        def add_detail_row(label, value, is_password=False):
            frame = ctk.CTkFrame(content_frame, fg_color="transparent")
            frame.pack(fill="x", pady=8)
            
            ctk.CTkLabel(
                frame, 
                text=label,
                font=("Segoe UI", 13, "bold"),
                text_color=self.text_secondary,
                width=100,
                anchor="e"
            ).pack(side="left", padx=(0, 15))
            
            if is_password:
                entry = ctk.CTkEntry(
                    frame, 
                    width=250, 
                    show="*",
                    font=("Segoe UI", 14),
                    fg_color=self.input_bg,
                    border_color=self.border_color,
                    border_width=1,
                    text_color=self.text_primary
                )
                entry.insert(0, value)
                entry.configure(state="readonly")
                entry.pack(side="left")
                return entry
            else:
                ctk.CTkLabel(
                    frame, 
                    text=value,
                    font=("Segoe UI", 14),
                    text_color=self.text_primary,
                    anchor="w",
                    wraplength=250
                ).pack(side="left", fill="x", expand=True)
                return None

        add_detail_row("Title:", password_record.title)
        add_detail_row("Username:", password_record.username)
        # show URL row only when value provided
        if password_record.url:
            add_detail_row("URL:", password_record.url)

        # custom inline password field with toggle and copy
        pwd_container = ctk.CTkFrame(content_frame, fg_color="transparent")
        pwd_container.pack(fill="x", pady=8)

        ctk.CTkLabel(pwd_container, text="Password:", font=("Segoe UI", 13, "bold"), 
                     text_color=self.text_secondary, width=100, anchor="e").pack(side="left", padx=(0, 15))

        # The input group frame
        input_group = ctk.CTkFrame(pwd_container, fg_color="transparent")
        input_group.pack(side="left", fill="x", expand=True)

        pwd_entry = ctk.CTkEntry(input_group, show="*", font=("Segoe UI", 14), 
                                 fg_color=self.input_bg, border_color=self.border_color)
        pwd_entry.insert(0, password_record.password)
        pwd_entry.configure(state="readonly")
        pwd_entry.pack(side="left", fill="x", expand=True, padx=(0, 5))

        # Inline Toggle Button
        def toggle_password():
            pwd_entry.configure(show="" if pwd_entry.cget("show") == "*" else "*")
            
        toggle_btn = ctk.CTkButton(input_group, text="👁", width=30, fg_color="transparent", 
                                   hover_color=self.input_bg, text_color=self.text_secondary, command=toggle_password)
        toggle_btn.pack(side="left", padx=2)
        ToolTip(toggle_btn, "Show/Hide password")

        # Inline Copy Button
        copy_btn = ctk.CTkButton(input_group, text="📋", width=30, fg_color="transparent", 
                                 hover_color=self.input_bg, text_color=self.text_secondary, 
                                 command=lambda: self.copy_to_clipboard(password_record.password))
        copy_btn.pack(side="left", padx=2)
        ToolTip(copy_btn, "Copy password to clipboard. Clipboard will be cleared in 30s.")
        if password_record.notes:
            add_detail_row("Notes:", password_record.notes)
        
        close_btn = self._create_button(view_window, "Close Window", view_window.destroy)
        close_btn.pack(pady=(0, 20))
        
        self._auto_size_window(view_window)

    def copy_to_clipboard(self, text: str) -> None:
        if not text:
            return

        pyperclip.copy(text)
        self.show_success("Password copied to clipboard! (Will clear in 30s)")

        # Schedule secure clearing
        self.after(30000, lambda: self._clear_clipboard_if_match(text))

    def _clear_clipboard_if_match(self, expected_value: str) -> None:
        try:
            current = pyperclip.paste()
            if current == expected_value:
                pyperclip.copy("")  # Clear clipboard
        except Exception:
            pass  # Clipboard might be inaccessible

    def show_password_generator(self, password_entry=None) -> None:
        gen_window = self._create_modal_window("Password Generator")
        content_frame = self._create_content_frame(gen_window)
        
        # Length
        ctk.CTkLabel(content_frame, text="Password Length", font=("Segoe UI", 13, "bold"), text_color=self.text_secondary).pack(anchor="w", pady=(0, 5))
        
        length_var = ctk.IntVar(value=16)
        length_frame = ctk.CTkFrame(content_frame, fg_color="transparent")
        length_frame.pack(fill="x", pady=(0, 15))
        
        length_slider = ctk.CTkSlider(
            length_frame,
            from_=8,
            to=64,
            number_of_steps=56,
            variable=length_var,
            button_color=self.button_color,
            button_hover_color=self.button_hover,
            progress_color=self.button_color
        )
        length_slider.pack(side="left", fill="x", expand=True, padx=(0, 15))
        
        length_label = ctk.CTkLabel(length_frame, text="16", font=("Segoe UI", 16, "bold"), text_color=self.text_primary, width=30)
        length_label.pack(side="right")
        length_slider.configure(command=lambda v: length_label.configure(text=str(int(v))))
        
        # Options
        options_frame = ctk.CTkFrame(content_frame, fg_color="transparent")
        options_frame.pack(fill="x", pady=(0, 20))
        
        lowercase_var = ctk.BooleanVar(value=True)
        uppercase_var = ctk.BooleanVar(value=True)
        digits_var = ctk.BooleanVar(value=True)
        punctuation_var = ctk.BooleanVar(value=True)
        
        for text, var in [("Lowercase (a-z)", lowercase_var), ("Uppercase (A-Z)", uppercase_var), 
                          ("Digits (0-9)", digits_var), ("Special (!@#)", punctuation_var)]:
            cb = ctk.CTkCheckBox(
                options_frame, 
                text=text, 
                variable=var,
                font=("Segoe UI", 14),
                text_color=self.text_primary,
                fg_color=self.button_color,
                hover_color=self.button_hover,
                border_color=self.border_color
            )
            cb.pack(side="left", expand=True, anchor="w")

        # Display Result
        result_frame = ctk.CTkFrame(content_frame, fg_color=self.input_bg, border_color=self.border_color, border_width=1, corner_radius=6)
        result_frame.pack(fill="x", pady=(0, 20), ipady=10)
        
        generated_password_var = ctk.StringVar()
        password_display = ctk.CTkEntry(
            result_frame,
            textvariable=generated_password_var,
            justify="center",
            show="*",
            font=("Segoe UI", 18, "bold"),
            fg_color="transparent",
            border_width=0,
            text_color=self.text_primary
        )
        password_display.pack(fill="x", padx=10, pady=5)
        
        # strength indicator similar to add/edit form
        strength_bar = ctk.CTkProgressBar(result_frame, height=6, corner_radius=3, fg_color=self.surface_color)
        strength_bar.pack(fill="x", padx=10, pady=(0,5))
        strength_bar.set(0)

        strength_label = ctk.CTkLabel(result_frame, text="Generate a password to see strength", font=("Segoe UI", 12), text_color=self.text_secondary)
        strength_label.pack()

        # Generator Actions
        action_frame = ctk.CTkFrame(content_frame, fg_color="transparent")
        action_frame.pack(fill="x")

        def generate_new_password():
            choices = []
            if lowercase_var.get(): choices.append("1")
            if uppercase_var.get(): choices.append("2")
            if digits_var.get(): choices.append("3")
            if punctuation_var.get(): choices.append("4")
            
            if not choices:
                self.show_error("Select at least one character type!")
                return
            
            new_pass = generate_password(length_var.get(), *choices)
            generated_password_var.set(new_pass)
            
            password_display.configure(show="")
            password_display.delete(0, "end")
            password_display.insert(0, new_pass)
            
            # update strength UI using shared helper
            self._update_strength_ui(strength_bar, strength_label, new_pass)

        def use_password():
            if password_entry and generated_password_var.get():
                password_entry.delete(0, "end")
                password_entry.insert(0, generated_password_var.get())
                gen_window.destroy()

        gen_btn = self._create_button(action_frame, "Generate", generate_new_password)
        gen_btn.pack(side="left", expand=True, fill="x", padx=(0, 5))
        
        use_btn = self._create_button(action_frame, "Use Password", use_password)
        use_btn.pack(side="right", expand=True, fill="x", padx=(5, 0))

        close_btn = self._create_button(gen_window, "Close", gen_window.destroy)
        close_btn.pack(pady=(0, 20))
        
        self._auto_size_window(gen_window)

    def delete_password(self, password_record) -> None:
        if CTkMessagebox(title="Confirm Delete", message=f"Are you sure you want to delete '{password_record.title}'?", icon="warning", option_1="Cancel", option_2="Delete").get() == "Delete":
            try:
                self.password_manager.delete_password(password_record.id)
                self.show_success(f"'{password_record.title}' deleted successfully!")
                self.load_passwords() 
            except Exception as e:
                self.show_error(f"Error deleting password: {e}")

    def edit_password(self, password_record) -> None:
        self._password_form_dialog(
            title=f"Edit Password",
            record=password_record,
            save_action=lambda rec: self.password_manager.update_password(password_record.id, rec),
            success_message="Password updated successfully!",
        )

    def add_password_dialog(self) -> None:
        self._password_form_dialog(
            title="Add New Password",
            record=None,
            save_action=lambda rec: self.password_manager.add_password(rec),
            success_message="Password added successfully!",
            safe_focus=True,
        )

    def search_passwords(self) -> None:
        search_term = self.search_entry.get().strip()
        if search_term:
            passwords = self.password_manager.get_password(search_term)
            # show the "show all" button and status message (only pack if not already visible)
            if not self.show_all_btn.winfo_ismapped():
                self.show_all_btn.pack(side="left", padx=(0, 10))
            count = len(passwords)
            if count:
                self.search_status_label.configure(
                    text=f"Found {count} result{'s' if count != 1 else ''} for '{search_term}'"
                )
            else:
                self.search_status_label.configure(
                    text=f"No results for '{search_term}'"
                )
        else:
            passwords = self.password_manager.get_all_passwords()
            # hide search-specific UI
            self.search_status_label.configure(text="")
            self.show_all_btn.pack_forget()

        self._render_passwords(passwords)

    def show_all_passwords(self) -> None:
        # clear search field and restore full list
        self.search_entry.delete(0, "end")
        self.search_status_label.configure(text="")
        self.show_all_btn.pack_forget()
        self.load_passwords()

    def lock_vault(self) -> None:
        # Cancel the periodic status timer so it doesn't fire after logout
        if hasattr(self, '_status_timer_id') and self._status_timer_id:
            self.after_cancel(self._status_timer_id)
            self._status_timer_id = None
        if self.vault:
            self.vault.lock()
            self.vault = None
            self.password_manager = None
        self.show_login_screen()
        if hasattr(self, '_auto_lock_timer') and self._auto_lock_timer:
            self.after_cancel(self._auto_lock_timer)
            self._auto_lock_timer = None

    # -----------------------------------------------------------
    # Settings dialog and related actions
    # -----------------------------------------------------------
    def show_settings(self) -> None:
        settings_window = self._create_modal_window("Settings")
        settings_window.geometry("500x400")
        content_frame = self._create_content_frame(settings_window)
        
        # Header
        ctk.CTkLabel(
            content_frame,
            text="Vault Settings",
            font=("Segoe UI", 20, "bold"),
            text_color=self.text_primary
        ).pack(pady=(10, 20))
        
        # Settings sections
        # 1. Change Master Password
        change_pw_frame = ctk.CTkFrame(content_frame, fg_color="transparent")
        change_pw_frame.pack(fill="x", pady=10, padx=20)
        
        ctk.CTkLabel(
            change_pw_frame,
            text="Security",
            font=("Segoe UI", 14, "bold"),
            text_color=self.text_secondary
        ).pack(anchor="w", pady=(0, 10))
        
        change_pw_btn = self._create_button(
            change_pw_frame,
            "Change Master Password",
            lambda: self.change_master_password(settings_window)
        )
        change_pw_btn.pack(fill="x")
        
        # 2. Export Vault
        export_frame = ctk.CTkFrame(content_frame, fg_color="transparent")
        export_frame.pack(fill="x", pady=10, padx=20)
        
        ctk.CTkLabel(
            export_frame,
            text="Data",
            font=("Segoe UI", 14, "bold"),
            text_color=self.text_secondary
        ).pack(anchor="w", pady=(0, 10))
        
        export_btn = self._create_button(export_frame, "Export Vault", self.export_vault)
        export_btn.pack(fill="x")
        # Added import/restore button per user request
        import_btn = self._create_button(export_frame, "Import / Restore Vault", self.import_vault)
        import_btn.pack(fill="x", pady=(10, 0))
        
        # 3. About
        about_frame = ctk.CTkFrame(content_frame, fg_color="transparent")
        about_frame.pack(fill="x", pady=10, padx=20)
        
        ctk.CTkLabel(
            about_frame,
            text="About",
            font=("Segoe UI", 14, "bold"),
            text_color=self.text_secondary
        ).pack(anchor="w", pady=(0, 10))
        
        about_btn = self._create_button(about_frame, "About Password Manager", self.show_about)
        about_btn.pack(fill="x")
        
        # Close button
        close_btn = self._create_button(settings_window, "Close", settings_window.destroy)
        close_btn.pack(pady=20)

        self._auto_size_window(settings_window)

    def change_master_password(self, parent_window) -> None:
        change_pw_window = self._create_modal_window("Change Master Password")
        content_frame = self._create_content_frame(change_pw_window)
        
        ctk.CTkLabel(
            content_frame,
            text="Change Master Password",
            font=("Segoe UI", 18, "bold"),
            text_color=self.text_primary
        ).pack(pady=(10, 20))
        
        old_pw_entry = self._create_form_field(content_frame, "Current Password", show="*")
        new_pw_entry = self._create_form_field(content_frame, "New Password", show="*")
        confirm_pw_entry = self._create_form_field(content_frame, "Confirm New Password", show="*")
        
        def save_new_password():
            old_pw = old_pw_entry.get()
            new_pw = new_pw_entry.get()
            confirm_pw = confirm_pw_entry.get()
            
            # Validations
            if not old_pw or not new_pw or not confirm_pw:
                self.show_error("All fields are required!")
                return
            
            if new_pw != confirm_pw:
                self.show_error("New passwords don't match!")
                return
            
            if old_pw == new_pw:
                self.show_error("New password must be different from current password!")
                return
            
            strength = check_password_strength(new_pw)
            if strength.score < 3:
                response = CTkMessagebox(
                    title="Weak Password",
                    message=f"Password strength: {strength.strength}\n\nContinue anyway?",
                    icon="warning",
                    option_1="Cancel",
                    option_2="Continue"
                )
                if response.get() != "Continue":
                    return
            
            # Change password
            try:
                if self.vault.change_master_password(old_pw, new_pw):
                    self.show_success("Master password changed successfully!")
                    change_pw_window.destroy()
                    parent_window.destroy()
                else:
                    self.show_error("Current password is incorrect!")
            except Exception as e:
                self.show_error(f"Failed to change password: {e}")
        
        save_btn = self._create_button(content_frame, "Change Password", save_new_password)
        save_btn.pack(pady=20)
        
        cancel_btn = self._create_button(content_frame, "Cancel", change_pw_window.destroy)
        cancel_btn.pack(pady=(0, 20))
        
        self._auto_size_window(change_pw_window)

    def export_vault(self) -> None:
        export_dir = filedialog.askdirectory(title="Select folder to export vault")
        if not export_dir:
            return

        try:
            export_folder = self.vault.export(export_dir)
            self.show_success(f"Vault exported to:\n{export_folder}")
        except Exception as e:
            self.show_error(f"Export failed: {e}")

    def import_vault(self) -> None:
        import_dir = filedialog.askdirectory(title="Select backup folder to restore")
        if not import_dir:
            return

        try:
            vault_name = Vault.import_from(import_dir)
            self.show_success(
                f"Vault '{vault_name}' restored! You can now unlock it from the login screen."
            )
        except VaultError as e:
            if "already exists" in str(e):
                response = CTkMessagebox(
                    title="Vault Already Exists",
                    message=str(e) + " Overwrite it?",
                    icon="warning",
                    option_1="Cancel",
                    option_2="Overwrite",
                )
                if response.get() == "Overwrite":
                    try:
                        vault_name = Vault.import_from(import_dir, overwrite=True)
                        self.show_success(
                            f"Vault '{vault_name}' restored! You can now unlock it from the login screen."
                        )
                    except Exception as exc:
                        self.show_error(f"Import failed: {exc}")
            else:
                self.show_error(str(e))
        except Exception as e:
            self.show_error(f"Import failed: {e}")

    def show_about(self) -> None:
        about_window = self._create_modal_window("About")
        content_frame = self._create_content_frame(about_window)
        
        ctk.CTkLabel(
            content_frame,
            text="Password Manager",
            font=("Segoe UI", 24, "bold"),
            text_color=self.text_primary
        ).pack(pady=(20, 5))
        
        ctk.CTkLabel(
            content_frame,
            text="Version 1.0.0",
            font=("Segoe UI", 14),
            text_color=self.text_secondary
        ).pack(pady=5)
        
        ctk.CTkLabel(
            content_frame,
            text="A secure, local password manager\nbuilt with Python",
            font=("Segoe UI", 12),
            text_color=self.text_secondary,
            justify="center"
        ).pack(pady=20)
        
        ctk.CTkLabel(
            content_frame,
            text="Features:",
            font=("Segoe UI", 13, "bold"),
            text_color=self.text_primary
        ).pack(anchor="w", padx=40, pady=(10, 5))
        
        features = [
            "• Argon2 password hashing",
            "• SQLCipher database encryption",
            "• Strong password generation",
            "• Local-only storage"
        ]
        
        for feature in features:
            ctk.CTkLabel(
                content_frame,
                text=feature,
                font=("Segoe UI", 12),
                text_color=self.text_secondary,
                anchor="w"
            ).pack(anchor="w", padx=60, pady=2)
        
        close_btn = self._create_button(about_window, "Close", about_window.destroy)
        close_btn.pack(pady=20)
        
        self._auto_size_window(about_window)

    def _refresh_status(self):
        """Periodically update status labels without reloading all rows."""
        if hasattr(self, 'current_passwords'):
            # count doesn't change here, only relative time
            updated_text = self._compute_relative_update(self.current_passwords)
            if hasattr(self, 'status_updated_label'):
                self.status_updated_label.configure(text=updated_text)
        # schedule next tick and store ID so it can be cancelled on lock
        self._status_timer_id = self.after(60000, self._refresh_status)

    def _start_status_timer(self):
        # Cancel any existing timer before starting a new one
        if hasattr(self, '_status_timer_id') and self._status_timer_id:
            self.after_cancel(self._status_timer_id)
        self._status_timer_id = self.after(60000, self._refresh_status)

    def _reset_auto_lock_timer(self):
        if hasattr(self, '_auto_lock_timer') and self._auto_lock_timer:
            self.after_cancel(self._auto_lock_timer)
            self._auto_lock_timer = None

        if self.vault and not self.vault.is_locked:
            self._auto_lock_timer = self.after(300000, self._auto_lock)  # 5 minutes

    def _auto_lock(self):
        if self.vault and not self.vault.is_locked:
            self.lock_vault()

if __name__ == "__main__":
    app = PasswordManagerApp()
    app.mainloop()