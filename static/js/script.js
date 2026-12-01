// Show a confirmation before submitting a ticket
document.addEventListener("DOMContentLoaded", function () {

    const ticketForm = document.querySelector(".ticket-form");

    if (ticketForm) {
        ticketForm.addEventListener("submit", function (event) {

            const confirmSubmit = confirm(
                "Are you sure you want to submit this support ticket?"
            );

            if (!confirmSubmit) {
                event.preventDefault();
            }

        });
    }

});