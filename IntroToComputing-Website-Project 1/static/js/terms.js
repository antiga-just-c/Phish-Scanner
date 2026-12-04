const agreementCheckbox = document.querySelector("#agree-checkbox");
const continueButton = document.querySelector("#continue-button");
const formHint = document.querySelector("#form-hint");

agreementCheckbox.addEventListener("change", () => {
  const accepted = agreementCheckbox.checked;
  continueButton.disabled = !accepted;
  formHint.textContent = accepted
    ? "You can continue to the home page."
    : "Check the box above to continue to the home page.";
});
